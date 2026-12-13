# Photocrypt: AES-encrypted image steganography

Hide a secret message inside a PNG image: the message is encrypted with AES-256-CBC, then written into a password-dependent bit plane of the pixels, with a password check embedded in the image itself.

> **Context:** two-person school project, "Invisible Message Transmission through Image Steganography" (presented April 2025). The slides are in [`Presentation.pdf`](Presentation.pdf).

## Features

- **Encrypt then hide**: AES-256-CBC with a random IV (PyCryptodome); key derived from the password with SHA-256.
- **Password verification**: SHA-1 of the password is embedded in the first pixel row, so a wrong password is rejected before extraction.
- **Key-dependent embedding**: each password character selects the LSB or the second LSB for the hash bits, and the password also selects the bit plane (1 to 8) used for the message.
- **Desktop GUI** (Tkinter): pick a cover image, type the message and password, preview original vs stego image side by side, extract and decrypt.
- **CLI demo**: `python photocrypt.py` embeds and extracts a test message in `mountain.png`.

## How it works

```mermaid
flowchart LR
    M[Message] --> E[AES-256-CBC<br/>key = SHA-256 of password<br/>random IV]
    E --> F["iv:ciphertext (base64)"]
    P[Password] --> H[SHA-1 of password]
    H -->|row 0, LSB or 2nd LSB| I[Cover PNG]
    P --> BP[bit plane = sum of chars mod 8 + 1]
    BP -->|row 1, pixel 0| I
    F -->|row 1 onwards, chosen bit plane,<br/>null terminator| I
    I --> S[Stego PNG]
```

Image layout:

| Location | Content |
| --- | --- |
| Row 0 | 160 bits of SHA-1(password), one bit per RGB channel |
| Row 1, pixel 0 | Bit plane number (3 bits) |
| Row 1, pixel 1 onwards | `base64(iv):base64(ciphertext)` + 8 zero bits |

Extraction reverses the steps: check the SHA-1, read the bit plane, read bits until the terminator, split IV and ciphertext, decrypt.

## Tech stack

Python 3, Pillow, NumPy, PyCryptodome, Tkinter.

## Run it

```bash
pip install pillow numpy pycryptodome

# GUI
python photocrypt_gui.py

# Round-trip demo on the sample image
python photocrypt.py
```

From Python:

```python
from photocrypt import embed_message_in_image, extract_message_from_image

embed_message_in_image("mountain.png", "stego.png", "meet at 6", "correct horse")
print(extract_message_from_image("stego.png", "correct horse"))
```

Use a lossless format (PNG). JPEG compression destroys the hidden bits. The cover image must be at least 54 pixels wide.

## Screenshots

| GUI | Original vs stego |
| --- | --- |
| _screenshot placeholder_ | _screenshot placeholder_ |

## Security notes

This is a teaching project, and its threat model is limited:

- **Confidentiality comes from AES**, not from hiding. Even if the hidden data is found, it stays encrypted.
- **Weak key derivation**: a single unsalted SHA-256 makes brute-forcing the password cheap. A real tool should use a slow KDF (Argon2id, scrypt or PBKDF2) with a salt.
- **The password hash is stored in the image**: unsalted SHA-1 of the password in row 0 lets an attacker test guesses offline without decrypting. A MAC over the ciphertext would be a better check.
- **No integrity protection**: AES-CBC without a MAC (or AES-GCM) does not detect tampering.
- **Detectable**: high bit planes (up to bit 8) create visible noise, and LSB embedding is detectable by standard steganalysis (chi-square, RS analysis). The fixed row layout is also a signature.
