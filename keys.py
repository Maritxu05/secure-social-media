from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import os

def generate_keys(user, password):
    # Create the user's folder if it doesn't already exist
    os.makedirs(f"users/{user}", exist_ok=True)

    # Generate a 2048-bit RSA key pair
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    # Serialize the private key to PEM format, encrypted with the user's password
    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode())
    )

    # Serialize the public key to PEM format 
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Save private key to disk 
    with open(f"users/{user}/{user}_private.pem", "wb") as f:
        f.write(pem_private)

    # Save public key to disk 
    with open(f"users/{user}/{user}_public.pem", "wb") as f:
        f.write(pem_public)

    return private_key, public_key