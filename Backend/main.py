from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from crypto_engine import CryptoEngine
import uvicorn
import base64
import json
import struct

app = FastAPI(title="Secure Steganography API")

# Enable CORS so frontend can talk to backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

crypto = CryptoEngine()

# Stored inside the encrypted data: MAGIC + info length + JSON (name, type) + file bytes
MAGIC = b"\x00SF1"

def pack_file(name: str, mime: str, data: bytes) -> bytes:
    info = json.dumps({"name": name, "mime": mime}, ensure_ascii=False).encode("utf-8")
    return MAGIC + struct.pack(">H", len(info)) + info + data

# Plain "def": key derivation is slow, so FastAPI runs these in a thread pool.
@app.post("/api/encrypt")
def encrypt_data(
    text: str = Form(None),
    file: UploadFile = File(None),
    password: str = Form(...)
):
    """Encrypts text or file content using AES-GCM."""
    if file:
        payload = pack_file(file.filename or "file",
                            file.content_type or "application/octet-stream",
                            file.file.read())
    elif text:
        payload = text.encode("utf-8")
    else:
        raise HTTPException(status_code=400, detail="Provide text or file.")

    blob = crypto.encrypt(payload, password)
    return {"status": "success", "data": base64.b64encode(blob).decode("ascii")}

@app.post("/api/decrypt")
def decrypt_data(
    encrypted_file: UploadFile = File(...),
    password: str = Form(...)
):
    """Decrypts an AES-GCM blob."""
    try:
        data = crypto.decrypt(encrypted_file.file.read(), password)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    info = {}
    if data.startswith(MAGIC):
        start = len(MAGIC) + 2
        end = start + struct.unpack(">H", data[len(MAGIC):start])[0]
        info = json.loads(data[start:end])
        data = data[end:]
    else:
        # Text messages, and files hidden by the previous version
        try:
            return {"status": "success", "type": "text", "content": data.decode("utf-8")}
        except UnicodeDecodeError:
            pass

    return {"status": "success", "type": "file",
            "filename": info.get("name"), "mime": info.get("mime"),
            "content": base64.b64encode(data).decode("ascii")}

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)