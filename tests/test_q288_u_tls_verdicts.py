"""Q288 lane U, row E5: Python 3.13 and later turn `VERIFY_X509_STRICT` and `VERIFY_X509_PARTIAL_CHAIN` on in every default TLS context, urllib3 (under
`requests`) does the same in the context it makes, and Jen's requests to Kea are `requests` calls. Every verdict Jen gives on a Kea certificate chain is the same
on Python 3.14 as on 3.12 (`jen.services.kea.kea_tls_context`): strict mode refuses honest private-CA chains (Q237 rejected it on purpose), and a partial chain
accepts an anchor the earlier Pythons did not.

Each case is a real HTTPS listener on the loopback with a certificate chain built here, asked through `kea.test_connection` / `kea.kea_command` with nothing
stubbed. The expected column is what Python 3.10 and 3.12 answered before the change."""

import contextlib
import datetime
import http.server
import ipaddress
import json
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from jen import extensions
from jen.services import kea

NOW = datetime.datetime.now(datetime.timezone.utc)
DAY = datetime.timedelta(days=1)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


class _Cert:
    """A certificate and its key. `issuer` None is self-signed. Each extension a strict verifier asks for can be left out."""

    def __init__(
        self,
        cn,
        issuer=None,
        ca=True,
        constraints=True,
        constraints_critical=True,
        key_usage=True,
        key_ids=True,
        sans=("127.0.0.1",),
        not_after=None,
    ):
        self.key = ec.generate_private_key(ec.SECP256R1())
        signer = issuer or self
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(cn))
            .issuer_name(issuer.cert.subject if issuer else _name(cn))
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - 10 * DAY)
            .not_valid_after(not_after or NOW + 100 * DAY)
        )
        if constraints:
            builder = builder.add_extension(
                x509.BasicConstraints(ca=ca, path_length=None), critical=constraints_critical
            )
        if key_usage:
            builder = builder.add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=ca,
                    crl_sign=ca,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        if key_ids:
            builder = builder.add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False
            )
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.key.public_key()), critical=False
            )
        if not ca:
            if sans:
                names = [x509.IPAddress(ipaddress.ip_address(s)) for s in sans]
                builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
            builder = builder.add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
        self.cert = builder.sign(signer.key, hashes.SHA256())

    def pem(self):
        return self.cert.public_bytes(serialization.Encoding.PEM)

    def key_pem(self):
        return self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )


class _Kea(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = json.dumps([{"result": 0, "text": "3.0.5"}]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def _listener(tmp_path, chain, key, client_ca=None):
    (tmp_path / "server.pem").write_bytes(b"".join(c.pem() for c in chain))
    (tmp_path / "server.key").write_bytes(key.key_pem())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "server.pem", tmp_path / "server.key")
    if client_ca is not None:
        (tmp_path / "client-ca.pem").write_bytes(client_ca.pem())
        ctx.load_verify_locations(tmp_path / "client-ca.pem")
        ctx.verify_mode = ssl.CERT_REQUIRED

    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass  # a client that refuses the chain drops the handshake

    server = Server(("127.0.0.1", 0), _Kea)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()
        server.server_close()


def _honest(**leaf):
    ca = _Cert("Home CA")
    server = _Cert("kea", issuer=ca, ca=False, **leaf)
    return [server], server, ca


def _no_key_identifiers():
    ca = _Cert("Home CA", key_ids=False)
    server = _Cert("kea", issuer=ca, ca=False, key_ids=False)
    return [server], server, ca


def _ca_without(**how):
    ca = _Cert("Home CA", **how)
    server = _Cert("kea", issuer=ca, ca=False)
    return [server], server, ca


def _intermediate(anchor):
    root = _Cert("Home Root")
    middle = _Cert("Home Issuing", issuer=root)
    server = _Cert("kea", issuer=middle, ca=False)
    return [server, middle], server, {"root": root, "intermediate": middle, "leaf": server}[anchor]


def _self_signed(**how):
    server = _Cert("kea", ca=False, **how)
    return [server], server, server


def _another_ca():
    chain, server, _ca = _honest()
    return chain, server, _Cert("Somebody else")


#: case -> (builder, whether Jen reaches Kea over it). The same on every Python.
CASES = {
    "an honest private CA": (_honest, True),
    "no Authority Key Identifier anywhere": (_no_key_identifiers, True),
    "a CA with no key usage": (lambda: _ca_without(key_usage=False), True),
    "a CA whose basic constraints are not critical": (lambda: _ca_without(constraints_critical=False), True),
    "a CA with no key identifiers": (lambda: _ca_without(key_ids=False), True),
    "root saved, intermediate sent": (lambda: _intermediate("root"), True),
    "only the intermediate saved": (lambda: _intermediate("intermediate"), False),
    "only the server certificate saved, which a CA signed": (lambda: _intermediate("leaf"), False),
    "a self-signed server certificate": (_self_signed, True),
    "a self-signed server certificate with no extensions but its name": (
        lambda: _self_signed(constraints=False, key_usage=False, key_ids=False),
        True,
    ),
    "the CA of somebody else": (_another_ca, False),
    "an expired server certificate": (lambda: _honest(not_after=NOW - DAY), False),
    "a certificate for another address": (lambda: _honest(sans=("10.9.9.9",)), False),
    "a certificate with no subject alternative name": (lambda: _honest(sans=()), False),
}


@pytest.mark.parametrize("case", list(CASES))
def test_the_verdict_on_a_kea_chain_is_the_same_on_every_python(case, tmp_path):
    builder, reached = CASES[case]
    chain, server, anchor = builder()
    (tmp_path / "ca.pem").write_bytes(anchor.pem())
    with _listener(tmp_path, chain, server) as url:
        version, error = kea.test_connection(url, "", "", verify=str(tmp_path / "ca.pem"), cert=kea.NO_CLIENT_CERT)
    assert (version == "3.0.5") is reached, error
    if not reached:
        assert "CERTIFICATE_VERIFY_FAILED" in error or "doesn't match" in error or "no appropriate" in error, error


@pytest.mark.parametrize("case", ["no Authority Key Identifier anywhere", "the CA of somebody else"])
def test_verification_switched_off_still_reaches_kea(case, tmp_path):
    chain, server, _anchor = CASES[case][0]()
    with _listener(tmp_path, chain, server) as url:
        version, error = kea.test_connection(url, "", "", verify=False, cert=kea.NO_CLIENT_CERT)
    assert version == "3.0.5", error


def test_a_command_with_the_saved_ca_and_client_certificate(tmp_path, monkeypatch):
    """`kea_command` with `[kea] api_ca` and a client certificate (a Kea control socket's `cert-required`): the CA has no key identifiers, and the listener
    requires Jen's certificate."""
    ca = _Cert("Home CA", key_ids=False)
    server = _Cert("kea", issuer=ca, ca=False, key_ids=False)
    jen_client = _Cert("jen", issuer=ca, ca=False)
    (tmp_path / "ca.pem").write_bytes(ca.pem())
    (tmp_path / "client.pem").write_bytes(jen_client.pem())
    (tmp_path / "client.key").write_bytes(jen_client.key_pem())
    with _listener(tmp_path, [server], server, client_ca=ca) as url:
        monkeypatch.setattr(extensions, "KEA_API_CA", str(tmp_path / "ca.pem"))
        monkeypatch.setattr(extensions, "KEA_API_CLIENT_CERT", str(tmp_path / "client.pem"))
        monkeypatch.setattr(extensions, "KEA_API_CLIENT_KEY", str(tmp_path / "client.key"))
        reply = kea.kea_command(
            "version-get", server={"id": 1, "name": "Kea", "api_url": url, "api_user": "", "api_pass": ""}
        )
    assert reply.get("result") == 0, reply


def test_the_context_is_what_python_312_and_earlier_make():
    """Neither flag Python 3.13 added, and verification with a name check left as they were."""
    context = kea.kea_tls_context()
    assert not context.verify_flags & (ssl.VERIFY_X509_STRICT | ssl.VERIFY_X509_PARTIAL_CHAIN)
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_each_request_gets_a_context_of_its_own():
    """The CA of one address is loaded INTO the context that verifies it: a shared context would trust one server's CA at another's address."""
    assert kea.kea_tls_context() is not kea.kea_tls_context()
