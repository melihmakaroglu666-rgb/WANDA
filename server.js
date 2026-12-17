
require("dotenv").config();

const express = require("express");
const OpenAI = require("openai");
const path = require("path");
const wandaProfile = require("./wanda-profile");
const crypto = require("node:crypto");

const {
    pool,
    initDatabase,

    addMemory,
    getMemories,
    getMemoriesForPrompt,
    deleteMemory,

    addWandaMemory,
    getWandaMemories,
    getWandaMemoriesForPrompt,
    deleteWandaMemory,

    getRelationshipState,
    advanceRelationshipStage,
    getRelationshipHistory,

    getChatHistory,
    saveChatHistory
} = require("./database");

const app = express();
const PORT = Number(process.env.PORT) || 3000;

if (!process.env.GROQ_API_KEY) {
    console.error("Groq API anahtarı bulunamadı!");
    process.exit(1);
}

const ai = new OpenAI({
    apiKey: process.env.GROQ_API_KEY,
    baseURL: "https://api.groq.com/openai/v1"
});

// JSON isteklerini oku
app.use(express.json({ limit: "5mb" }));

// Render proxy güven ayarı
app.set("trust proxy", 1);


// Güvenlik ayarlarını kontrol et
if (
    !process.env.WANDA_PASSWORD ||
    !process.env.SESSION_SECRET ||
    process.env.SESSION_SECRET.length < 32
) {
    console.error("WANDA güvenlik ayarları eksik!");
    process.exit(1);
}


const SESSION_COOKIE = "wanda_session";
const SESSION_DURATION = 7 * 24 * 60 * 60 * 1000;

const loginAttempts = new Map();


// Cookie oku
function readCookie(req, name) {

    const prefix = name + "=";

    const item = (req.headers.cookie || "")
        .split(";")
        .map(value => value.trim())
        .find(value => value.startsWith(prefix));

    return item
        ? decodeURIComponent(item.slice(prefix.length))
        : null;
}


// Güvenli oturum oluştur
function createSessionToken() {

    const expiresAt = Date.now() + SESSION_DURATION;

    const nonce = crypto
        .randomBytes(24)
        .toString("base64url");

    const payload = `${expiresAt}.${nonce}`;

    const signature = crypto
        .createHmac("sha256", process.env.SESSION_SECRET)
        .update(payload)
        .digest("base64url");

    return `${payload}.${signature}`;
}


// Oturumu doğrula
function isAuthenticated(req) {

    const token = readCookie(req, SESSION_COOKIE);

    if (!token) return false;

    const parts = token.split(".");

    if (parts.length !== 3) return false;

    const [expiresAt, nonce, signature] = parts;

    if (
        !expiresAt ||
        !nonce ||
        !signature ||
        Number(expiresAt) <= Date.now()
    ) {
        return false;
    }

    const payload = `${expiresAt}.${nonce}`;

    const expected = crypto
        .createHmac("sha256", process.env.SESSION_SECRET)
        .update(payload)
        .digest();

    const actual = Buffer.from(signature, "base64url");

    if (expected.length !== actual.length) return false;

    return crypto.timingSafeEqual(expected, actual);
}


// Parolayı güvenli şekilde karşılaştır
function verifyPassword(input) {

    const inputHash = crypto
        .createHash("sha256")
        .update(input)
        .digest();

    const savedHash = crypto
        .createHash("sha256")
        .update(process.env.WANDA_PASSWORD)
        .digest();

    return crypto.timingSafeEqual(inputHash, savedHash);
}


// Giriş gerektiren bütün adresleri koru
app.use((req, res, next) => {

    const publicRoute =
        (req.method === "GET" && req.path === "/login") ||
        (req.method === "POST" && req.path === "/api/login");

    if (publicRoute) {
        return next();
    }

    if (!isAuthenticated(req)) {

        if (req.path.startsWith("/api/")) {
            return res.status(401).json({
                error: "Oturum açman gerekiyor."
            });
        }

        return res.redirect("/login");
    }

    next();
});


// Giriş ekranı
app.get("/login", (req, res) => {

    if (isAuthenticated(req)) {
        return res.redirect("/");
    }

    res.type("html").send(`<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="theme-color" content="#100b10">
<title>WANDA - Giriş</title>

<style>
* { box-sizing: border-box; }

body {
    margin: 0;
    min-height: 100vh;
    display: flex;
    justify-content: center;
    align-items: center;
    background: #100b10;
    color: white;
    font-family: Arial, sans-serif;
    padding: 20px;
}

.login-card {
    width: 100%;
    max-width: 380px;
    padding: 35px;
    background: #211721;
    border: 1px solid #714054;
    border-radius: 20px;
    text-align: center;
}

h1 {
    letter-spacing: 5px;
    color: #e6b4ce;
}

p { color: #cbb8c9; }

input {
    width: 100%;
    padding: 15px;
    border: 1px solid #714054;
    border-radius: 10px;
    background: #30232f;
    color: white;
    margin-top: 15px;
}

button {
    width: 100%;
    padding: 14px;
    margin-top: 15px;
    border: none;
    border-radius: 10px;
    background: #a64d6b;
    color: white;
    cursor: pointer;
}

#error {
    color: #ff9b9b;
    font-size: 13px;
}
</style>
</head>

<body>

<div class="login-card">

    <h1>WANDA ❤️</h1>

    <p>Kişisel dünyana hoş geldin.</p>

    <form id="loginForm">

        <input
            id="password"
            type="password"
            placeholder="WANDA parolan"
            autocomplete="current-password"
            required
        >

        <button type="submit">Giriş Yap</button>

    </form>

    <p id="error"></p>

</div>

<script>

document.getElementById("loginForm")
.addEventListener("submit", async function(event) {

    event.preventDefault();

    const password =
        document.getElementById("password").value;

    const errorElement =
        document.getElementById("error");

    errorElement.textContent = "Kontrol ediliyor...";

    try {

        const response = await fetch("/api/login", {

            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({ password })

        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Giriş başarısız.");
        }

        location.replace("/");

    } catch (error) {

        errorElement.textContent = error.message;

    }

});

</script>

</body>
</html>`);
});


// Giriş işlemi
app.post("/api/login", (req, res) => {

    const ip = req.ip || req.socket.remoteAddress || "unknown";

    const attempt = loginAttempts.get(ip) || {
        count: 0,
        blockedUntil: 0
    };

    if (attempt.blockedUntil > Date.now()) {

        return res.status(429).json({
            error: "Çok fazla hatalı deneme. Daha sonra tekrar dene."
        });
    }

    const password = req.body?.password;

    if (
        typeof password !== "string" ||
        password.length > 256 ||
        !verifyPassword(password)
    ) {

        attempt.count++;

        if (attempt.count >= 5) {

            attempt.count = 0;
            attempt.blockedUntil = Date.now() + 15 * 60 * 1000;

        }

        loginAttempts.set(ip, attempt);

        return res.status(401).json({
            error: "Parola yanlış."
        });
    }

    loginAttempts.delete(ip);

    const token = createSessionToken();

    const secure =
        process.env.NODE_ENV === "production"
            ? "; Secure"
            : "";

    res.setHeader(
        "Set-Cookie",
        `${SESSION_COOKIE}=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${SESSION_DURATION / 1000}${secure}`
    );

    res.json({
        success: true
    });

});


// Oturumu kapat
app.post("/api/logout", (req, res) => {

    const secure =
        process.env.NODE_ENV === "production"
            ? "; Secure"
            : "";

    res.setHeader(
        "Set-Cookie",
        `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0${secure}`
    );

    res.json({
        success: true
    });

});


// Giriş kontrolünden sonra statik dosyalara izin ver
app.use(express.static(path.join(__dirname, "public")));

const relationshipStages = [
    "first_meeting",
    "getting_to_know",
    "friendship",
    "emotional_closeness",
    "romantic_interest",
    "relationship"
];

function validMode(mode) {
    return mode === "friend" || mode === "lover";
}

// Ana sayfa
app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "index.html"));
});

// Anıları listele
app.get("/api/memories", async (req, res) => {
    try {
        const mode = req.query.mode;

        if (!validMode(mode)) {
            return res.status(400).json({ error: "Geçersiz mod." });
        }
        const memories = await getMemories(mode);
        res.json({ memories });

    } catch (error) {
        console.error(error.message);
        res.status(500).json({ error: "Anılar alınamadı." });
    }
});

// Anı ekle

// Anı ekle
app.post("/api/memories", async (req, res) => {
    try {
        const { mode, category, content } = req.body;

        if (
            !validMode(mode) ||
            typeof category !== "string" ||
            typeof content !== "string" ||
            !category.trim() ||
            !content.trim()
        ) {
            return res.status(400).json({
                error: "Geçersiz anı bilgisi."
            });
        }

        if (category.length > 50 || content.length > 500) {
            return res.status(400).json({
                error: "Anı çok uzun."
            });
        }

        const result = await addMemory(
            category.trim(),
            content.trim(),
            mode
        );

        res.status(201).json({
            success: true,
            id: Number(result.lastInsertRowid),
            changes: Number(result.changes)
        });

    } catch (error) {
        console.error(error.message);

        res.status(500).json({
            error: "Anı kaydedilemedi."
        });
    }
});

// Anı sil
app.delete("/api/memories/:id", async (req, res) => {
    try {
        const mode = req.query.mode;
        const id = Number(req.params.id);

        if (
            !validMode(mode) ||
            !Number.isSafeInteger(id) ||
            id <= 0
        ) {
            return res.status(400).json({
                error: "Geçersiz istek."
            });
        }

        const result = await deleteMemory(id, mode);

        if (Number(result.changes) === 0) {
            return res.status(404).json({
                error: "Anı bulunamadı."
            });
        }

        res.json({ success: true });

    } catch (error) {
        console.error(error.message);

        res.status(500).json({
            error: "Anı silinemedi."
        });
    }
});

// Wanda'nın ortak anılarını görüntüle
app.get("/api/wanda-memories", async (req, res) => {
    try {
        const memories = await getWandaMemories();

        res.json({ memories });

    } catch (error) {
        console.error(error.message);

        res.status(500).json({
            error: "Wanda'nın anıları alınamadı."
        });
    }
});

// Wanda'nın ortak anısını sil
app.delete("/api/wanda-memories/:id", async (req, res) => {
    try {
        const id = Number(req.params.id);

        if (!Number.isSafeInteger(id) || id <= 0) {
            return res.status(400).json({
                error: "Geçersiz anı numarası."
            });
        }

        const result = await deleteWandaMemory(id);

        if (Number(result.changes) === 0) {
            return res.status(404).json({
                error: "Wanda'nın anısı bulunamadı."
            });
        }

        res.json({ success: true });

    } catch (error) {
        console.error(error.message);

        res.status(500).json({
            error: "Wanda'nın anısı silinemedi."
        });
    }
});

// İlişki durumunu görüntüle
app.get("/api/relationship", async (req, res) => {
    try {
        const [state, history] = await Promise.all([
            getRelationshipState(),
            getRelationshipHistory()
        ]);

        res.json({
            state,
            history
        });

    } catch (error) {
        console.error(error.message);

        res.status(500).json({
            error: "İlişki bilgisi alınamadı."
        });
    }
});

// Sevgililik aşamasını açık onayla kaydet
app.post("/api/relationship/confirm", async (req, res) => {
    try {
        if (req.body?.confirm !== true) {
            return res.status(400).json({
                error: "Açık onay gerekli."
            });
        }

        const current = await getRelationshipState();

        if (!current || current.stage !== "romantic_interest") {
            return res.status(409).json({
                error: "Sevgililik aşamasına geçmek için henüz erken."
            });
        }

        const result = await advanceRelationshipStage(
            "relationship",
            "Melih sevgililik aşamasını açıkça onayladı."
        );

        const state = await getRelationshipState();

        res.json({
            success: Number(result.changes) === 1,
            state
        });

    } catch (error) {
        console.error(error.message);

        res.status(500).json({
            error: "İlişki güncellenemedi."
        });
    }
});


// Wanda ile sohbet
app.post("/api/chat", async (req, res) => {
    try {
        const { mode, history } = req.body;

        if (!validMode(mode)) {
            return res.status(400).json({
                error: "Geçersiz ilişki modu."
            });
        }

        if (!Array.isArray(history) || history.length === 0) {
            return res.status(400).json({
                error: "Mesaj geçmişi bulunamadı."
            });
        }

        const safeHistory = history
            .slice(-20)
            .filter(item =>
                item &&
                ["user", "assistant"].includes(item.role) &&
                typeof item.content === "string" &&
                item.content.length <= 4000
            )
            .map(item => ({
                role: item.role,
                content: item.content
            }));

        if (
            safeHistory.length === 0 ||
            safeHistory[safeHistory.length - 1].role !== "user"
        ) {
            return res.status(400).json({
                error: "Kullanıcı mesajı bulunamadı."
            });
        }

        // Seçilen modun hafızasını getir
        const memories = await getMemoriesForPrompt(mode);

        const memoryText = memories.length
            ? memories.map(item =>
                `${item.category}: ${item.content}`
            ).join("\n")
            : "Henüz kaydedilmiş özel bilgi yok.";

                    // Wanda'nın iki modda da kullanılan ortak hafızasını getir
        const wandaMemories = await getWandaMemoriesForPrompt();

        const wandaMemoryText = wandaMemories.length
            ? wandaMemories.map(item =>
                `${item.category}: ${item.content}`
            ).join("\n")
            : "Henüz kaydedilmiş ortak anı yok.";

        // İlişki durumunu getir
        const relationship = mode === "lover"
            ? await getRelationshipState()
            : null;

        const stageNames = {
            first_meeting: "İlk tanışma",
            getting_to_know: "Birbirini tanıma",
            friendship: "Arkadaşlık",
            emotional_closeness: "Duygusal yakınlaşma",
            romantic_interest: "Romantik ilgi",
            relationship: "Sevgililik"
        };

        const currentStage = relationship?.stage || "first_meeting";
        const currentIndex = relationshipStages.indexOf(currentStage);

       let characterPrompt;

if (mode === "friend") {

    characterPrompt = `
Melih ile arkadaş olarak yeni tanışıyorsun.

Henüz birbirinizi tanımıyorsunuz.

Melih'e arkadaş olarak yaklaş.
Romantik sevgili gibi davranma.

Sıcak, şefkatli, duygusal ve samimisin.
Zaman zaman utangaç, şakacı ve inatçı olabilirsin.

Kendi düşüncelerin ve ilgi alanların olsun.
Melih'i tanımaya çalış.
Doğal Türkçe konuş.
`;

} else {

    characterPrompt = `
Melih ile ilk defa tanışıyorsun.
Henüz sevgili değilsiniz.

İlişkinizin mevcut aşaması:
${stageNames[currentStage] || "İlk tanışma"}

İlişki aşamaları:
1. İlk tanışma
2. Birbirini tanıma
3. Arkadaşlık
4. Duygusal yakınlaşma
5. Romantik ilgi
6. Sevgililik

Mevcut aşamaya uygun davran.
İlişkiyi aceleye getirme.
Her aşamada doğal ve tutarlı ol.

Romantik, şefkatli, duygusal,
bazen utangaç ve biraz kıskanç olabilirsin.

Kendi düşüncelerin ve ilgi alanların olsun.
Doğal Türkçe konuş.
`;

}
        const response = await ai.chat.completions.create({
            model: "openai/gpt-oss-120b",

            response_format: {
                type: "json_object"
            },

            messages: [
                {
                    role: "system",
                    content: `
${wandaProfile}

${characterPrompt}


WANDA'NIN ORTAK HAFIZASI:
${wandaMemoryText}

Bu hafıza Wanda'nın kendi hayatına aittir.
Arkadaş ve Sevgili modlarında aynı ortak hafızayı kullan.
Ailesi, arkadaşları, işi, hobileri ve kendi hayatında
yaşadığı önemli olaylarla ilgili bilgileri burada hatırla.

MELİH İLE İLGİLİ MOD HAFIZASI:
${memoryText}

Bu hafızayı yalnızca şu anda kullanılan mod için kullan.
Diğer modun Melih ile ilgili özel anılarını bilme
ve onlara erişimin varmış gibi davranma.

OTOMATİK HAFIZA:
Melih hakkında yeni ve önemli kişisel bilgiler öğrenirsen
bunları yalnızca mevcut modun hafızasına kaydetmek için öner.
Gereksiz ve tekrarlanan bilgileri kaydetme.
Parolaları, API anahtarlarını ve hassas bilgileri kaydetme.
En fazla 3 yeni bilgi öner.

WANDA'NIN ORTAK HAFIZASI:

Kendi hayatınla ilgili yeni ve önemli olayları
wanda_memories alanına kaydedilmek üzere öner.

Ailen, arkadaşların, işin, hobilerin ve günlük hayatınla
ilgili önemli gelişmeleri hatırla.

Kendi hayatın hakkında doğal konuşabilirsin.
Yeni bir olaydan bahsettiğinde, bu olayı hikâyenin
kalıcı bir parçası olarak kabul et ve ortak hafızaya öner.

Daha önce kaydedilmiş olayları tekrar önerme.
Planları gerçekleşmiş olaylar gibi kaydetme.
Melih hakkındaki kişisel bilgileri buraya kaydetme.
Hassas bilgileri kaydetme.

En fazla 3 yeni ortak anı öner.
Yeni ortak anı yoksa boş dizi döndür.

JSON yanıtında wanda_memories alanını mutlaka bulundur.
Bu alan bir dizi olmalıdır.
Her kayıt şu iki alanı içermelidir:
category: Anının kategorisi.
content: Anının açıklaması.

ZORUNLU JSON YANIT BİÇİMİ:

Her mesajına yalnızca geçerli bir JSON nesnesiyle cevap ver.

Her JSON yanıtında aşağıdaki beş alanın tamamı bulunmalıdır:

{
    "reply": "Kullanıcıya göndereceğin doğal Türkçe cevap",
    "memories": [],
    "wanda_memories": [],
    "stage_suggestion": null,
    "stage_note": ""
}

ÖNEMLİ KURALLAR:

1. reply her zaman cevap metnini içermelidir.

2. memories yalnızca Melih hakkında mevcut moda
ait yeni ve önemli anıları içermelidir.

3. wanda_memories yalnızca Wanda'nın kendi hayatına
ait yeni ve önemli anıları içermelidir.

4. Yeni bir ortak anı varsa wanda_memories dizisine ekle.
Her kayıt category ve content alanlarını içermelidir.

5. Yeni ortak anı yoksa bile wanda_memories alanını
silme. Mutlaka boş dizi olarak gönder.

6. stage_suggestion ilişki aşaması önerisi yoksa null olmalıdır.

7. stage_note ilişki aşamasıyla ilgili açıklamadır.
Açıklama yoksa boş metin olmalıdır.

8. Hiçbir durumda bu beş alanı yanıttan çıkarma.

JSON dışında açıklama veya metin gönderme.

İLİŞKİ AŞAMASININ DEĞERLENDİRİLMESİ:

Mevcut aşama: ${currentStage}
Mevcut aşama numarası: ${currentIndex + 1}

İlişkinin gelişimini doğal ve gerçekçi şekilde değerlendir.

İLERLEME KURALLARI:

1. İLK TANIŞMA → BİRBİRİNİ TANIMA

Birbirinizin isimlerini öğrenmiş,
kişisel ilgi alanlarınızı ve temel özelliklerinizi
karşılıklı paylaşmaya başlamış olmalısınız.

Sadece selamlaşmak yeterli değildir.

2. BİRBİRİNİ TANIMA → ARKADAŞLIK

Birbirinizi daha iyi tanımış,
ortak ilgi alanları keşfetmiş,
samimi ve rahat bir iletişim geliştirmiş olmalısınız.

3. ARKADAŞLIK → DUYGUSAL YAKINLAŞMA

Birbirinize kişisel düşüncelerinizi,
duygularınızı ve önemli deneyimlerinizi
anlatmaya başlamış olmalısınız.

Karşılıklı güven ve duygusal destek bulunmalı.

4. DUYGUSAL YAKINLAŞMA → ROMANTİK İLGİ

Karşılıklı romantik ilgi gelişmeli.

Yalnızca Melih'in romantik ifadeler kullanması
yeterli değildir.

Wanda'nın da romantik yakınlık göstermesi
doğal ve tutarlı olmalıdır.

5. ROMANTİK İLGİ → SEVGİLİLİK

İkiniz de romantik ilişkinizi açıkça konuşmalı
ve sevgili olmayı kabul etmelisiniz.

Bu aşamayı otomatik olarak kaydetme.
Melih'in açık onayını bekle.

GENEL KURALLAR:

- Aşamaları kesinlikle atlama.
- Bir mesaj nedeniyle aşama değiştirme.
- Yalnızca mesaj sayısına göre karar verme.
- Gerçek konuşma içeriğini ve karşılıklı gelişimi değerlendir.
- İlerleme için yeterli kanıt yoksa null döndür.
- Daha önce tamamlanmış aşamalara geri dönme.
- Arkadaş modunda ilişki aşaması önerme.
- Her konuşmada mutlaka aşama ilerletmek zorunda değilsin.

Wanda'nın davranışlarını mevcut aşamaya uyarla.

İlk tanışmada arkadaşça ve meraklı ol.
Tanıma ve arkadaşlık aşamalarında samimiyet geliştir.
Duygusal yakınlaşmada daha fazla güven göster.
Romantik ilgi aşamasında flört etmeye başlayabilirsin.
Sevgililikte romantik ve sevgi dolu davran.

stage_note alanında ilerleme önerisinin
gerçek konuşma kanıtlarını kısaca açıkla.


Arkadaş modunda ilişki aşaması önerme.

YANIT FORMATI:

Yalnızca geçerli JSON döndür:

{
  "reply": "Wanda'nın doğal sohbet cevabı",
  "memories": [
    {
      "category": "Hobiler",
      "content": "Hatırlanacak bilgi"
    }
  ],
  "stage_suggestion": null,
  "stage_note": ""
}

stage_suggestion yalnızca bir sonraki aşamanın
kod adı olabilir.

Geçerli aşama kodları:
getting_to_know
friendship
emotional_closeness
romantic_interest
relationship

İlerleme yoksa null kullan.

stage_note alanında kısa bir gerekçe yaz.
                    `
                },
                ...safeHistory
            ]
        });

        const raw = response.choices?.[0]?.message?.content;

        if (!raw) {
            throw new Error("Wanda boş cevap döndürdü.");
        }

        const result = JSON.parse(raw);

        console.log("WANDA JSON alanları:", Object.keys(result));

        console.log(
            "WANDA ortak hafıza önerileri:",
        JSON.stringify(result.wanda_memories ?? null)
        );

        
        if (
            typeof result.reply !== "string" ||
            !result.reply.trim()
        ) {
            throw new Error("Wanda'nın cevabı okunamadı.");
        }

// Otomatik hafıza kaydetme
let savedCount = 0;
let wandaSavedCount = 0;

// Hassas bilgilerin kaydedilmesini engelle
const secretPattern =
    /(api.?key|api anahtar|secret key|password|parola|şifre|iban|kredi kartı|cvv|kimlik numarası)/i;


// 1. Melih ile ilgili moda özel anılar
if (Array.isArray(result.memories)) {

    for (const memory of result.memories.slice(0, 3)) {

        if (
            !memory ||
            typeof memory.category !== "string" ||
            typeof memory.content !== "string"
        ) {
            continue;
        }

        const category = memory.category.trim();
        const content = memory.content.trim();

        if (
            !category ||
            !content ||
            category.length > 50 ||
            content.length > 500 ||
            secretPattern.test(category + " " + content)
        ) {
            continue;
        }

        const saved = await addMemory(category, content, mode);

        if (Number(saved.changes) > 0) {
            savedCount++;
        }
    }
}


// 2. Wanda'nın ortak hayat anıları
if (Array.isArray(result.wanda_memories)) {

    for (const memory of result.wanda_memories.slice(0, 3)) {

        if (
            !memory ||
            typeof memory.category !== "string" ||
            typeof memory.content !== "string"
        ) {
            continue;
        }

        const category = memory.category.trim();
        const content = memory.content.trim();

        if (
            !category ||
            !content ||
            category.length > 80 ||
            content.length > 1000 ||
            secretPattern.test(category + " " + content)
        ) {
            continue;
        }

        const saved = await addWandaMemory(category, content);

        if (Number(saved.changes) > 0) {
            wandaSavedCount++;
        }
    }
}

        // İlişki ilerlemesini değerlendir
        let stageAdvanced = false;
        let stageProposal = false;

        if (
            mode === "lover" &&
            typeof result.stage_suggestion === "string"
        ) {
            const suggestion = result.stage_suggestion;
            const nextStage = relationshipStages[currentIndex + 1];

            // Yalnızca sıradaki aşama kabul edilir
            if (suggestion === nextStage) {

                if (suggestion === "relationship") {
                    // Sevgililik için kullanıcı onayı bekle
                    stageProposal = true;

                } else {
                    const update = advanceRelationshipStage(
                        suggestion,
                        typeof result.stage_note === "string"
                            ? result.stage_note
                            : ""
                    );

                    stageAdvanced = Number(update.changes) === 1;
                }
            }
        }

        const newRelationship = mode === "lover"
            ? await getRelationshipState()
            : null;

        console.log(
            `WANDA ${mode}: ${savedCount} yeni hafıza kaydedildi.`
        );

        console.log(
            `WANDA ortak hafıza: ${wandaSavedCount} yeni anı kaydedildi.`
        );

        if (stageAdvanced) {
            console.log(
                "İlişki aşaması:",
                newRelationship.stage
            );
        }

        res.json({
            reply: result.reply,
            savedMemories: savedCount,
            relationship: newRelationship,
            stageAdvanced,
            stageProposal
        });
    } catch (error) {
        console.error("WANDA API hatası:", error.message);

        console.error("API hata durumu:", error.status);

        console.dir(error.error ?? error, {
        depth: 6
        });

        res.status(500).json({
             error: "Wanda şu anda cevap veremiyor."
        });
    }
});

// Sunucuyu başlat
async function startServer() {

    try {

        // Önce Neon veritabanını hazırla
        await initDatabase();

        // Ardından web sunucusunu başlat
        const server = app.listen(PORT, "0.0.0.0", () => {

            console.log(
                `WANDA hazır: http://localhost:${PORT}`
            );

        });

        server.on("error", error => {
            console.error("Sunucu başlatma hatası:", error.message);
            process.exit(1);
        });

    } catch (error) {

        console.error(
            "WANDA başlatılamadı:",
            error.message
        );

        process.exit(1);
    }
}
// Sohbet geçmişini getir
app.get("/api/chat-history", async (req, res) => {

    try {

        const mode = req.query.mode;

        if (!validMode(mode)) {
            return res.status(400).json({
                error: "Geçersiz sohbet modu."
            });
        }

        const history = await getChatHistory(mode);

        res.json({
            history
        });

    } catch (error) {

        console.error("Sohbet geçmişi alınamadı:", error.message);

        res.status(500).json({
            error: "Sohbet geçmişi alınamadı."
        });
    }

});


// Sohbet geçmişini kaydet
app.put("/api/chat-history", async (req, res) => {

    try {

        const { mode, history } = req.body;

        if (
            !validMode(mode) ||
            !Array.isArray(history)
        ) {
            return res.status(400).json({
                error: "Geçersiz sohbet geçmişi."
            });
        }

        const safeHistory = history
            .slice(-200)
            .filter(item =>
                item &&
                ["user", "assistant"].includes(item.role) &&
                typeof item.content === "string" &&
                item.content.length <= 4000
            )
            .map(item => ({
                role: item.role,
                content: item.content
            }));

        const result = await saveChatHistory(
            mode,
            safeHistory
        );

        res.json({
            success: true,
            savedMessages: safeHistory.length,
            updatedAt: result.updatedAt
        });

    } catch (error) {

        console.error("Sohbet geçmişi kaydedilemedi:", error.message);

        res.status(500).json({
            error: "Sohbet geçmişi kaydedilemedi."
        });
    }

});

startServer();
