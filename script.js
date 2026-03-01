// --- КОНСТАНТЫ (В точности как в Android) ---
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const PBKDF2_ITERATIONS = 341221;
const PBKDF2_PREFIX = "P1";
const ARGON2_PREFIX = "A1";
const DELIMITER = "$";

// --- ЛОКАЛИЗАЦИЯ (I18N) ---
const i18n = {
    en: {
        title: "CryptoText",
        inputPlaceholder: "Enter text to encrypt or encrypted string to decrypt...",
        passwordPlaceholder: "Enter password (key)",
        lblAlg: "Encryption Algorithm:",
        btnEncrypt: "Encrypt",
        btnDecrypt: "Decrypt",
        outputPlaceholder: "Result will appear here...",
        btnCopy: "Copy",
        langBtn: "RU",
        loader: "Processing...",
        errNoInput: "Please enter text.",
        errNoPass: "Please enter a password.",
        errDecrypt: "Decryption failed. Wrong password or corrupted data.",
        msgCopied: "Copied to clipboard!",
        errHTTPS: "Crypto works only on HTTPS or localhost."
    },
    ru: {
        title: "Шифратор Текста",
        inputPlaceholder: "Введите текст для шифрования или зашифрованную строку для дешифровки...",
        passwordPlaceholder: "Введите пароль (ключ)",
        lblAlg: "Алгоритм шифрования:",
        btnEncrypt: "Зашифровать",
        btnDecrypt: "Расшифровать",
        outputPlaceholder: "Результат появится здесь...",
        btnCopy: "Копировать",
        langBtn: "EN",
        loader: "Обработка...",
        errNoInput: "Пожалуйста, введите текст.",
        errNoPass: "Пожалуйста, введите пароль.",
        errDecrypt: "Ошибка дешифровки. Неверный пароль или поврежденные данные.",
        msgCopied: "Скопировано в буфер обмена!",
        errHTTPS: "Шифрование работает только по HTTPS или на localhost."
    }
};

let currentLang = 'en';

function toggleLanguage() {
    currentLang = currentLang === 'en' ? 'ru' : 'en';
    applyLanguage();
}

function applyLanguage() {
    const dict = i18n[currentLang];
    document.getElementById('lblTitle').innerText = dict.title;
    document.getElementById('inputText').placeholder = dict.inputPlaceholder;
    document.getElementById('inputPassword').placeholder = dict.passwordPlaceholder;
    document.getElementById('lblAlg').innerText = dict.lblAlg;
    document.getElementById('btnEncrypt').innerText = dict.btnEncrypt;
    document.getElementById('btnDecrypt').innerText = dict.btnDecrypt;
    document.getElementById('outputText').placeholder = dict.outputPlaceholder;
    document.getElementById('btnCopy').innerText = dict.btnCopy;
    document.getElementById('btnLang').innerText = dict.langBtn;
    document.getElementById('loader').innerText = dict.loader;
}

// --- УТИЛИТЫ ---
function bytesToBase64(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary);
}

function base64ToBytes(base64) {
    const binary_string = window.atob(base64);
    const bytes = new Uint8Array(binary_string.length);
    for (let i = 0; i < binary_string.length; i++) {
        bytes[i] = binary_string.charCodeAt(i);
    }
    return bytes;
}

// --- КРИПТОГРАФИЯ ---

// 1. Вывод ключа PBKDF2
async function getPBKDF2Key(password, salt) {
    const enc = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
        "raw", enc.encode(password), { name: "PBKDF2" }, false, ["deriveKey"]
    );
    return await window.crypto.subtle.deriveKey(
        { name: "PBKDF2", salt: salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
        keyMaterial, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );
}

// 2. Вывод ключа Argon2id (через hash-wasm)
async function getArgon2Key(password, salt) {
    const keyBytes = await hashwasm.argon2id({
        password: password,
        salt: salt,
        parallelism: 1,
        iterations: 2,
        memorySize: 65536, // 64 MB
        hashLength: 32,    // 256 bits (32 bytes)
        outputType: 'binary'
    });
    return await window.crypto.subtle.importKey(
        "raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]
    );
}

// 3. Шифрование
async function encryptData(plainText, password, prefix) {
    const enc = new TextEncoder();
    const salt = window.crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
    const iv = window.crypto.getRandomValues(new Uint8Array(IV_LENGTH));

    let cryptoKey;
    if (prefix === ARGON2_PREFIX) {
        cryptoKey = await getArgon2Key(password, salt);
    } else {
        cryptoKey = await getPBKDF2Key(password, salt);
    }

    const cipherTextBuffer = await window.crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv, tagLength: 128 },
        cryptoKey,
        enc.encode(plainText)
    );
    
    const cipherText = new Uint8Array(cipherTextBuffer);
    
    // Сборка: salt + iv + cipherText
    const combined = new Uint8Array(salt.length + iv.length + cipherText.length);
    combined.set(salt, 0);
    combined.set(iv, salt.length);
    combined.set(cipherText, salt.length + iv.length);

    return prefix + DELIMITER + bytesToBase64(combined);
}

// 4. Дешифрование
async function decryptData(encryptedString, password) {
    let prefix = PBKDF2_PREFIX;
    let dataB64 = encryptedString;

    // Парсинг префикса
    if (encryptedString.includes(DELIMITER)) {
        const parts = encryptedString.split(DELIMITER, 2);
        prefix = parts[0];
        dataB64 = parts[1];
    }

    const data = base64ToBytes(dataB64);
    if (data.length < SALT_LENGTH + IV_LENGTH + 1) {
        throw new Error("Invalid encrypted data length");
    }

    const salt = data.slice(0, SALT_LENGTH);
    const iv = data.slice(SALT_LENGTH, SALT_LENGTH + IV_LENGTH);
    const cipherText = data.slice(SALT_LENGTH + IV_LENGTH);

    let cryptoKey;
    if (prefix === ARGON2_PREFIX) {
        cryptoKey = await getArgon2Key(password, salt);
    } else if (prefix === PBKDF2_PREFIX) {
        cryptoKey = await getPBKDF2Key(password, salt);
    } else {
        throw new Error("Unknown prefix");
    }

    const decryptedBuffer = await window.crypto.subtle.decrypt(
        { name: "AES-GCM", iv: iv, tagLength: 128 },
        cryptoKey,
        cipherText
    );

    return new TextDecoder().decode(decryptedBuffer);
}

// --- ОБРАБОТЧИКИ UI ---
async function handleAction(action) {
    // Проверка поддержки Web Crypto API (Требует HTTPS)
    if (!window.crypto || !window.crypto.subtle) {
        alert(i18n[currentLang].errHTTPS);
        return;
    }

    const input = document.getElementById('inputText').value.trim();
    const password = document.getElementById('inputPassword').value;
    const algPrefix = document.getElementById('selectAlg').value;
    const outputField = document.getElementById('outputText');
    const loader = document.getElementById('loader');

    if (!input) { alert(i18n[currentLang].errNoInput); return; }
    if (!password) { alert(i18n[currentLang].errNoPass); return; }

    outputField.value = "";
    loader.style.display = "block";

    // Даем UI обновиться перед тяжелыми вычислениями (Argon2 требует времени)
    setTimeout(async () => {
        try {
            if (action === 'encrypt') {
                const result = await encryptData(input, password, algPrefix);
                outputField.value = result;
            } else {
                const result = await decryptData(input, password);
                outputField.value = result;
            }
        } catch (e) {
            console.error(e);
            alert(i18n[currentLang].errDecrypt);
        } finally {
            loader.style.display = "none";
        }
    }, 50);
}

function copyToClipboard() {
    const text = document.getElementById('outputText');
    if (!text.value) return;
    text.select();
    document.execCommand('copy');
    
    const btn = document.getElementById('btnCopy');
    const originalText = btn.innerText;
    btn.innerText = i18n[currentLang].msgCopied;
    setTimeout(() => { btn.innerText = originalText; }, 2000);
}

// Инициализация языка при загрузке
applyLanguage();