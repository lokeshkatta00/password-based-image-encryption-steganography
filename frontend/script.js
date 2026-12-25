/* =========================================
   PART 1: API CLIENT
   ========================================= */
const API_URL = "http://localhost:8000/api";

const apiPost = async (path, formData) => {
    let response;
    try {
        response = await fetch(`${API_URL}/${path}`, { method: "POST", body: formData });
    } catch {
        throw new Error("Cannot reach the server. Is the backend running on port 8000?");
    }
    const json = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(json.detail || `Request failed (${response.status})`);
    return json;
};

const encrypt = async (text, file, password) => {
    const formData = new FormData();
    formData.append("password", password);
    if (text) formData.append("text", text);
    if (file) formData.append("file", file);
    return base64ToUint8Array((await apiPost("encrypt", formData)).data);
};

// Sent as a file upload: plain form fields are capped at 1 MB by the server.
const decrypt = (encryptedBytes, password) => {
    const formData = new FormData();
    formData.append("password", password);
    formData.append("encrypted_file", new Blob([encryptedBytes]), "payload.bin");
    return apiPost("decrypt", formData);
};

// Utilities
const base64ToUint8Array = (base64) => {
    const binaryString = window.atob(base64);
    const len = binaryString.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) bytes[i] = binaryString.charCodeAt(i);
    return bytes;
};

const uint8ArrayToBase64 = (bytes) => {
    let binary = '';
    const len = bytes.byteLength;
    for (let i = 0; i < len; i++) binary += String.fromCharCode(bytes[i]);
    return window.btoa(binary);
};

/* =========================================
   PART 2: STEGANOGRAPHY ENGINE
   ========================================= */
class Steganography {
    constructor() {
        this.HEADER_SIZE = 4;
    }

    getCapacity(canvas) {
        // includes the 4-byte length header
        return Math.floor((canvas.width * canvas.height * 3) / 8);
    }

    embed(canvas, dataBytes) {
        const ctx = canvas.getContext('2d');
        const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const pixels = imgData.data;

        const payload = new Uint8Array(this.HEADER_SIZE + dataBytes.length);

        // Store length in first 4 bytes
        payload[0] = (dataBytes.length >>> 24) & 255;
        payload[1] = (dataBytes.length >>> 16) & 255;
        payload[2] = (dataBytes.length >>> 8) & 255;
        payload[3] = dataBytes.length & 255;

        payload.set(dataBytes, this.HEADER_SIZE);

        const requiredBits = payload.length * 8;
        const availableBits = canvas.width * canvas.height * 3;

        if (requiredBits > availableBits) {
            throw new Error(
                `Data too large. Need ${requiredBits} bits, have ${availableBits} bits.`
            );
        }

        let bitPos = 0;

        for (let i = 0; i < payload.length; i++) {
            for (let b = 7; b >= 0; b--) {
                const bit = (payload[i] >> b) & 1;

                const pixelIndex =
                    Math.floor(bitPos / 3) * 4 +
                    (bitPos % 3);

                pixels[pixelIndex] =
                    (pixels[pixelIndex] & 0xFE) | bit;

                bitPos++;
            }
        }

        ctx.putImageData(imgData, 0, 0);
    }

    extract(canvas) {
        const ctx = canvas.getContext('2d');
        const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const pixels = imgData.data;

        let bitPos = 0;

        const readByte = () => {
            let value = 0;

            for (let b = 7; b >= 0; b--) {
                const pixelIndex =
                    Math.floor(bitPos / 3) * 4 +
                    (bitPos % 3);

                value |= (pixels[pixelIndex] & 1) << b;

                bitPos++;
            }

            return value;
        };

        const length =
            (readByte() << 24) |
            (readByte() << 16) |
            (readByte() << 8) |
            readByte();

        if (length <= 0 || length > this.getCapacity(canvas) - this.HEADER_SIZE) {
            throw new Error("No hidden data found or data corrupted.");
        }

        const result = new Uint8Array(length);

        for (let i = 0; i < length; i++) {
            result[i] = readByte();
        }

        return result;
    }

    fileToBytes(file) {
        return new Promise((resolve, reject) => {
            const reader = new FileReader();

            reader.onload = () => {
                resolve(new Uint8Array(reader.result));
            };

            reader.onerror = reject;

            reader.readAsArrayBuffer(file);
        });
    }
}
/* =========================================
   PART 3: UI & LOGIC
   ========================================= */
const stego = new Steganography();
let extractedEncryptedBytes = null; 
// Separate results, so the Image and Document tabs don't overwrite each other
let decodedImage = null;
let decodedDoc = null;

// --- Helper: Image Preview ---
const showPreview = (inputId, imgId, metaId) => {
    const input = document.getElementById(inputId);
    const img = document.getElementById(imgId);
    const meta = document.getElementById(metaId);

    input.addEventListener('change', function() {
        if (this.files && this.files[0]) {
            const reader = new FileReader();
            reader.onload = function(e) {
                if(img) img.src = e.target.result;
                if(meta) meta.innerText = `${input.files[0].name} (${(input.files[0].size/1024).toFixed(1)} KB)`;
            }
            reader.readAsDataURL(this.files[0]);
        }
    });
};

// Initialize Previews
showPreview('imgEncCover', 'imgEncCoverPreview', 'imgEncCoverMeta');
showPreview('imgEncSecret', 'imgEncSecretPreview', 'imgEncSecretMeta');
showPreview('imgDecFile', 'imgDecPreview', null);
showPreview('docEncCover', 'docEncCoverPreview', 'docEncCoverMeta');
showPreview('docDecFile', 'docDecPreview', null);
showPreview('docEncFile', null, 'docEncFileMeta');

// --- Helper: Load to Canvas ---
// forEncode: paint a white background first, because transparent pixels lose hidden bits.
const loadToCanvas = async (fileInputId, canvasId, callback, forEncode = false) => {
    const file = document.getElementById(fileInputId).files[0];
    if (!file) return alert("Please select an image first.");

    let bitmap;
    try {
        bitmap = await createImageBitmap(file, forEncode ? {} :
            { colorSpaceConversion: 'none', premultiplyAlpha: 'none' });
    } catch {
        return alert("This image could not be opened. Use a PNG or JPEG.");
    }
    const canvas = document.getElementById(canvasId);
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (forEncode) {
        ctx.fillStyle = '#fff';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
    }
    ctx.drawImage(bitmap, 0, 0);
    await callback(canvas);
};

const downloadUrl = (url, name) => {
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.click();
};

const downloadCanvas = (canvas, filename) => new Promise((resolve, reject) => {
    canvas.toBlob(blob => {
        if (!blob) return reject(new Error("Could not create the PNG. Try a smaller cover image."));
        const url = URL.createObjectURL(blob);
        downloadUrl(url, filename.replace(/\.png$/i, '') + '.png');
        setTimeout(() => URL.revokeObjectURL(url), 10000);
        resolve();
    }, 'image/png');
});

// --- 1. MESSAGE STEGANOGRAPHY ---
window.encode = async () => {
    try {
        const password = document.getElementById('encPass').value;
        const text = document.getElementById('encText').value;
        
        // Get filename without forcing extension
        let filename = document.getElementById('encFilename').value.trim();
        if (!filename) filename = 'secret_message'; // Default name if empty

        if (!password || !text) return alert("Password and Text required.");

        loadToCanvas('encImg', 'encCanvas', async (canvas) => {
            try {
                const encryptedBytes = await encrypt(text, null, password);
                stego.embed(canvas, encryptedBytes);
                await downloadCanvas(canvas, filename);
                alert("Message Encoded & Saved!");
            } catch (e) { alert("Error: " + e.message); }
        }, true);
    } catch (e) { console.error(e); }
};

window.decode = () => {
    extractedEncryptedBytes = null;
    document.getElementById('cipherOutput').value = '';
    document.getElementById('decryptedOutput').value = '';
    loadToCanvas('decImg', 'decCanvas', (canvas) => {
        try {
            extractedEncryptedBytes = stego.extract(canvas);
            document.getElementById('cipherOutput').value = uint8ArrayToBase64(extractedEncryptedBytes);
            alert("Encrypted data extracted! Now enter password to decrypt.");
        } catch (e) { alert("Extraction failed: " + e.message); }
    });
};

window.unlock = async () => {
    if (!extractedEncryptedBytes) return alert("Please extract data first.");
    const password = document.getElementById('decPass').value;
    if (!password) return alert("Password required.");

    try {
        const result = await decrypt(extractedEncryptedBytes, password);
        if (result.type !== 'text') return alert("This image hides a file. Use the Image or Document tab.");
        document.getElementById('decryptedOutput').value = result.content;
    } catch (e) { alert("Decryption failed: " + e.message); }
};

// --- 2. IMAGE STEGANOGRAPHY ---
const updateCapacity = async (coverId, secretId, prefix) => {
    const cover = document.getElementById(coverId).files[0];
    const secret = document.getElementById(secretId).files[0];
    const bar = document.getElementById(prefix);
    if (!cover || !secret) return bar.classList.remove('visible');

    const bitmap = await createImageBitmap(cover);
    const capacity = stego.getCapacity(bitmap);
    // 4 length + 16 salt + 12 nonce + 16 tag + file-info header
    const needed = secret.size + 54 + new TextEncoder().encode(secret.name + secret.type).length + 32;
    const pct = (needed / capacity) * 100;

    bar.classList.add('visible');
    const fill = document.getElementById(prefix + 'Fill');
    fill.style.width = `${Math.min(pct, 100)}%`;
    fill.className = 'cap-fill ' + (pct > 100 ? 'danger' : (pct > 80 ? 'warn' : ''));
    document.getElementById(prefix + 'Left').innerText = `${needed} / ${capacity} bytes`;
    document.getElementById(prefix + 'Pct').innerText = pct > 100 ? 'Too large: use a bigger cover' : `${pct.toFixed(1)}%`;
};

[['imgEncCover', 'imgEncSecret', 'imgEncCap'], ['docEncCover', 'docEncFile', 'docEncCap']].forEach(ids =>
    ids.slice(0, 2).forEach(id =>
        document.getElementById(id).addEventListener('change', () => updateCapacity(...ids))));

window.imgEncode = async () => {
    const password = document.getElementById('imgEncPass').value;
    const fileInput = document.getElementById('imgEncSecret');
    
    // Get filename without forcing extension
    let filename = document.getElementById('imgEncFilename').value.trim();
    if (!filename) filename = 'hidden_image';

    if (!password || !fileInput.files[0]) return alert("Password and Secret Image required.");

    loadToCanvas('imgEncCover', 'imgEncCanvas', async (canvas) => {
        try {
            const encryptedBytes = await encrypt(null, fileInput.files[0], password);
            stego.embed(canvas, encryptedBytes);
            await downloadCanvas(canvas, filename);
            alert("Image Hidden Successfully!");
        } catch (e) { alert("Error: " + e.message); }
    }, true);
};

window.imgDecode = () => {
    const password = document.getElementById('imgDecPass').value;
    if (!password) return alert("Password required.");

    decodedImage = null;
    document.getElementById('imgDecodedWrap').classList.remove('visible');

    loadToCanvas('imgDecFile', 'imgDecCanvas', async (canvas) => {
        try {
            const result = await decrypt(stego.extract(canvas), password);
            if (result.type !== 'file') return alert("Decoded data was text, not an image.");

            const mime = result.mime || 'image/png';
            if (result.mime && !mime.startsWith('image/')) return alert("This is a document. Use the Document tab.");

            const url = URL.createObjectURL(base64ToBlob(result.content, mime));
            decodedImage = { url, name: result.filename || 'extracted_image.png' };
            document.getElementById('imgDecodedImg').src = url;
            document.getElementById('imgDecodedWrap').classList.add('visible');
        } catch (e) { alert("Error: " + e.message); }
    });
};

window.downloadDecodedImg = () => {
    if (!decodedImage) return alert("Please extract an image first.");
    downloadUrl(decodedImage.url, decodedImage.name);
};

// --- 3. DOCUMENT STEGANOGRAPHY ---

window.docEncode = async () => {
    const password = document.getElementById('docEncPass').value;
    const fileInput = document.getElementById('docEncFile');
    
    // Get filename without forcing extension
    let filename = document.getElementById('docEncFilename').value.trim();
    if (!filename) filename = 'hidden_document';

    if (!password || !fileInput.files[0]) return alert("Password and Document required.");

    loadToCanvas('docEncCover', 'docEncCanvas', async (canvas) => {
        try {
            const encryptedBytes = await encrypt(null, fileInput.files[0], password);
            stego.embed(canvas, encryptedBytes);
            await downloadCanvas(canvas, filename);
            alert("Document Hidden Successfully!");
        } catch (e) { alert("Error: " + e.message); }
    }, true);
};

window.docDecode = () => {
    const password = document.getElementById('docDecPass').value;
    if (!password) return alert("Password required.");

    decodedDoc = null;
    document.getElementById('docDecodedWrap').classList.remove('visible');

    loadToCanvas('docDecFile', 'docDecCanvas', async (canvas) => {
        try {
            const result = await decrypt(stego.extract(canvas), password);
            // Text files made by the old version come back as type "text"
            const blob = result.type === 'file'
                ? base64ToBlob(result.content, result.mime || 'application/octet-stream')
                : new Blob([result.content], { type: 'text/plain' });
            const name = result.filename || (result.type === 'file' ? 'extracted_file' : 'extracted_file.txt');

            decodedDoc = { url: URL.createObjectURL(blob), name };
            document.getElementById('docDecodedMeta').innerText = `${name} (${(blob.size / 1024).toFixed(1)} KB)`;
            document.getElementById('docDecodedWrap').classList.add('visible');
        } catch (e) { alert("Error: " + e.message); }
    });
};

window.downloadDecodedDoc = () => {
    if (!decodedDoc) return alert("Please extract a document first.");
    downloadUrl(decodedDoc.url, decodedDoc.name);
};

// --- Helpers ---
function base64ToBlob(base64, mimeType) {
    const byteChars = atob(base64);
    const byteNumbers = new Array(byteChars.length);
    for (let i = 0; i < byteChars.length; i++) byteNumbers[i] = byteChars.charCodeAt(i);
    const byteArray = new Uint8Array(byteNumbers);
    return new Blob([byteArray], {type: mimeType});
}

// --- Navigation ---
window.showPage = (pageId) => {
    document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('nav ul li a').forEach(a => a.classList.remove('active'));
    document.getElementById(pageId).classList.add('active');
    document.getElementById('nav-' + pageId).classList.add('active');
};

window.showSub = (parentId, subId) => {
    const parent = document.getElementById(parentId);
    parent.querySelectorAll('.sub-section').forEach(s => s.classList.remove('active'));
    parent.querySelectorAll('.sub-tab').forEach(t => t.classList.remove('active'));
    document.getElementById(parentId + '-' + subId).classList.add('active');
    const buttons = parent.querySelectorAll('.sub-tab');
    if(subId === 'enc') buttons[0].classList.add('active');
    else buttons[1].classList.add('active');
};