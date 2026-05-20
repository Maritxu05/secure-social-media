import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization

def create_certificate(user, private_key, public_key):
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, user)
    ])
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        public_key
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        # Our certificate will be valid for 10 days
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)
    ).add_extension(
        x509.SubjectAlternativeName([x509.DNSName("localhost")]),
        critical=False,
    # Sign our certificate with our private key
    ).sign(private_key, hashes.SHA256())
    # Write our certificate out to disk.
    with open(f"users/{user}/{user}_certificate.pem", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

def verify_certificate(user):
    with open(f"users/{user}/{user}_certificate.pem", "rb") as f:
        cert = f.read()

    cert_object = x509.load_pem_x509_certificate(cert)
    if cert_object.not_valid_after_utc <  datetime.datetime.now(datetime.timezone.utc):
        return False
    
    if cert_object.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value != user:
        return False
    
    return True

