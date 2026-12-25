# Image Data Security

Run the backend (from the `Backend` folder):

    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    python main.py

Run the frontend (second terminal, from the `frontend` folder):

    python3 -m http.server 5500

Open http://localhost:5500

Notes:
- The cover image needs about 2.7 pixels per byte hidden (a 1 MB file needs about 2.8 megapixels).
- Share the output PNG as a file. Apps that recompress images (e.g. WhatsApp photos) destroy the hidden data.
