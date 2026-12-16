"""Local CA for TLS interception using the openssl CLI."""
import ipaddress
import os
import re
import shutil
import ssl
import subprocess
import threading

from config import CA_DIR


class CertAuthority:
    def __init__(self):
        self.ca_crt = os.path.join(CA_DIR, "ca.crt")
        self.ca_key = os.path.join(CA_DIR, "ca.key")
        self.leaf_key = os.path.join(CA_DIR, "leaf.key")
        self.certs = os.path.join(CA_DIR, "certs")
        self._ctx = {}
        self._lock = threading.Lock()

    @staticmethod
    def available():
        return shutil.which("openssl") is not None

    def _run(self, *args):
        subprocess.run(args, check=True, capture_output=True)

    def ensure(self):
        os.makedirs(self.certs, mode=0o700, exist_ok=True)
        os.chmod(CA_DIR, 0o700)
        if not (os.path.isfile(self.ca_crt) and os.path.isfile(self.ca_key)):
            self._run("openssl", "genrsa", "-out", self.ca_key, "2048")
            self._run("openssl", "req", "-x509", "-new", "-nodes", "-key", self.ca_key,
                      "-sha256", "-days", "3650", "-subj", "/CN=pentest-ui local CA",
                      "-out", self.ca_crt)
        if not os.path.isfile(self.leaf_key):
            self._run("openssl", "genrsa", "-out", self.leaf_key, "2048")
        for f in (self.ca_key, self.leaf_key):
            os.chmod(f, 0o600)

    def context(self, host):
        with self._lock:
            if host in self._ctx:
                return self._ctx[host]
            crt = self._mint(host)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(crt, self.leaf_key)
            self._ctx[host] = ctx
            return ctx

    def _mint(self, host):
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", host)
        crt = os.path.join(self.certs, safe + ".crt")
        if os.path.isfile(crt):
            return crt
        try:
            ipaddress.ip_address(host)
            san = "IP:" + host
        except ValueError:
            san = "DNS:" + host
        csr = os.path.join(self.certs, safe + ".csr")
        self._run("openssl", "req", "-new", "-key", self.leaf_key, "-subj", f"/CN={host}", "-out", csr)
        ext = os.path.join(self.certs, safe + ".ext")
        with open(ext, "w") as fh:
            fh.write(f"subjectAltName={san}\nbasicConstraints=CA:FALSE\n"
                     "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
        self._run("openssl", "x509", "-req", "-in", csr, "-CA", self.ca_crt, "-CAkey", self.ca_key,
                  "-CAcreateserial", "-out", crt, "-days", "825", "-sha256", "-extfile", ext)
        os.remove(csr)
        os.remove(ext)
        return crt
