from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

def encrypt(message, public_key):
    # Encrypt a small piece of data (e.g. the Group Key) using RSA with OAEP padding
    ciphertext = public_key.encrypt(
        message,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return ciphertext

def encrypt_message(message, group_key, sender_username):
    # Encrypt a message using AES-256-GCM with the shared Group Key
    data = message.encode("utf-8")

    # The sender's username is passed as Additional Authenticated Data (AAD)
    aad = sender_username.encode()

    aesgcm = AESGCM(group_key)

    # A fresh 12-byte nonce is generated for every message
    nonce = os.urandom(12)

    ct = aesgcm.encrypt(nonce, data, aad)

    # Return both ciphertext and nonce — the nonce is needed to decrypt
    return ct, nonce

def decrypt_message(ciphertext, nonce, group_key, sender_username):
    # Decrypt a message using AES-256-GCM
    aesgcm = AESGCM(group_key)
    aad = sender_username.encode()
    ct = aesgcm.decrypt(nonce, ciphertext, aad)
    return ct.decode()

def decrypt(ciphertext, private_key):
    # Decrypt RSA-encrypted data (e.g. the Group Key) using the recipient's private key
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return plaintext