"""Starts the server on HTTPS (needed for phone cameras). Usage: python run.py"""
import os, socket, ipaddress, datetime
import uvicorn

base = os.path.dirname(os.path.abspath(__file__))
cert, key = os.path.join(base, "cert.pem"), os.path.join(base, "key.pem")


def my_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def make_cert(ip):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fest.local")])
    now = datetime.datetime.now(datetime.timezone.utc)
    san = x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.DNSName("fest.local"),
                                       x509.IPAddress(ipaddress.ip_address(ip)),
                                       x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                                       x509.IPAddress(ipaddress.ip_address("192.168.137.1"))])
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=60)).add_extension(san, critical=False)
         .sign(k, hashes.SHA256()))
    open(key, "wb").write(k.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.TraditionalOpenSSL,
                                          serialization.NoEncryption()))
    open(cert, "wb").write(c.public_bytes(serialization.Encoding.PEM))


ip = my_ip()
if not os.path.exists(cert):
    make_cert(ip)
print(f"\n  Students register : https://{ip}:8443/\n  Staff scanner     : https://{ip}:8443/scan"
      f"\n  Admin dashboard   : https://{ip}:8443/admin\n")
uvicorn.run("app:app", host="0.0.0.0", port=8443, ssl_certfile=cert, ssl_keyfile=key)
