# Эталоны для trust: цепочки сертификатов и подписи CertificateVerify TLS 1.3,
# сделанные openssl (корень → промежуточный → сервер; EC P-256 и RSA 2048 с
# SHA-256) — openssl же и подтверждает каждую верную цепочку (openssl verify) и
# подпись (openssl dgst -verify); отказы: чужой хост, просрочен, ещё не начался,
# испорченная подпись, нет промежуточного, чужой корень, схема rsa_pkcs1_sha256
# в CertificateVerify и ключ P-521 (Unsupported). С trust 7 — цепочки на P-384
# и смешанные с ECDSA-SHA384 / SHA512 и RSA-SHA384 / SHA512, CertificateVerify
# ECDSA P-384 SHA-384 и RSA-PSS SHA-384 / SHA-512. Пишет cases.saltic — группу CASES:
#   [«chain», хост, сейчас ГГГГММДДЧЧММССZ, hex корня, hex цепочки через «,»,
#    yes или имя ошибки]
#   [«spoken», hex сертификата, схема, hex подписи, hex хеша переписки, yes или ошибка]
#   python3 -I workbench/references/trust.py
import os, subprocess, tempfile, time

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "trust", "checks")
NOW = time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + 86400))
SPOKEN = b" " * 64 + b"TLS 1.3, server CertificateVerify\x00"

def run(*words):
    return subprocess.run(list(words), check=True, capture_output=True).stdout

def der(path):
    return run("openssl", "x509", "-in", path, "-outform", "DER")

def key(work, name, kind):
    path = os.path.join(work, name + ".key")
    if kind == "rsa":
        run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", path)
    else:
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + kind, "-out", path)
    return path

def ext(work, name, text):
    path = os.path.join(work, name + ".ext")
    open(path, "w").write(text)
    return path

def root(work, name, kind, digest="sha256"):
    k = key(work, name, kind)
    path = os.path.join(work, name + ".pem")
    run("openssl", "req", "-x509", "-new", "-key", k, "-out", path, "-days", "3650", "-subj", "/CN=" + name, "-" + digest,
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    return k, path

def issued(work, name, kind, parent, text, days=365, digest="sha256", start=None):
    k = key(work, name, kind)
    csr = os.path.join(work, name + ".csr")
    path = os.path.join(work, name + ".pem")
    run("openssl", "req", "-new", "-key", k, "-out", csr, "-subj", "/CN=" + name)
    command = ["openssl", "x509", "-req", "-in", csr, "-CA", parent[1], "-CAkey", parent[0], "-out", path, "-" + digest, "-extfile", ext(work, name, text)]
    if start:
        command += ["-not_before", start[0], "-not_after", start[1]]
    else:
        command += ["-days", str(days)]
    run(*command)
    return k, path

CA = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"
LEAF = "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:shop.test,DNS:*.api.test\n"

rows = []
with tempfile.TemporaryDirectory() as work:
    for kind in ["prime256v1", "rsa"]:
        top = root(work, "root-" + kind, kind)
        middle = issued(work, "middle-" + kind, kind, top, CA)
        leaf = issued(work, "leaf-" + kind, kind, middle, LEAF)
        run("openssl", "verify", "-CAfile", top[1], "-untrusted", middle[1], leaf[1])
        chain = [der(leaf[1]).hex(), der(middle[1]).hex()]
        hexroot = der(top[1]).hex()
        rows.append(["chain", "shop.test", NOW, hexroot, ",".join(chain), "yes"])
        rows.append(["chain", "x.api.test", NOW, hexroot, ",".join(chain), "yes"])
        rows.append(["chain", "evil.test", NOW, hexroot, ",".join(chain), "WrongHost"])
        rows.append(["chain", "shop.test", "20300101000000Z", hexroot, ",".join(chain), "Expired"])
        rows.append(["chain", "shop.test", "20200101000000Z", hexroot, ",".join(chain), "Expired"])
        rows.append(["chain", "shop.test", NOW, hexroot, chain[0], "UntrustedRoot"])
        stranger = root(work, "stranger-" + kind, kind)
        rows.append(["chain", "shop.test", NOW, der(stranger[1]).hex(), ",".join(chain), "UntrustedRoot"])
        broken = bytearray(der(leaf[1]))
        broken[-5] ^= 1
        rows.append(["chain", "shop.test", NOW, hexroot, ",".join([bytes(broken).hex(), chain[1]]), "BadChain"])
        digest = os.urandom(32)
        message = os.path.join(work, "spoken-" + kind)
        open(message, "wb").write(SPOKEN + digest)
        if kind == "rsa":
            sign = ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32"]
            scheme = "2052"
        else:
            sign = []
            scheme = "1027"
        signature = run("openssl", "dgst", "-sha256", "-sign", leaf[0], *sign, message)
        pub = os.path.join(work, "pub-" + kind)
        run("openssl", "pkey", "-in", leaf[0], "-pubout", "-out", pub)
        sigfile = os.path.join(work, "sig-" + kind)
        open(sigfile, "wb").write(signature)
        run("openssl", "dgst", "-sha256", "-verify", pub, *sign, "-signature", sigfile, message)
        rows.append(["spoken", der(leaf[1]).hex(), scheme, signature.hex(), digest.hex(), "yes"])
        rows.append(["spoken", der(leaf[1]).hex(), scheme, signature.hex(), os.urandom(32).hex(), "BadServerSignature"])
        rows.append(["spoken", der(leaf[1]).hex(), "1025", signature.hex(), digest.hex(), "Unsupported"])
    # с trust 7: P-384 и SHA-384 / SHA-512 — цепочки (кривая — из ключа, хеш — из OID подписи)
    for name, kinds, digests in [("ec384", ["secp384r1", "secp384r1", "prime256v1"], ["sha384", "sha384", "sha384"]),
                                 ("ec512", ["secp384r1", "prime256v1", "secp384r1"], ["sha512", "sha256", "sha512"]),
                                 ("rsa384", ["rsa", "rsa", "rsa"], ["sha512", "sha384", "sha384"])]:
        top = root(work, "root-" + name, kinds[0], digests[0])
        middle = issued(work, "middle-" + name, kinds[1], top, CA, digest=digests[1])
        leaf = issued(work, "leaf-" + name, kinds[2], middle, LEAF, digest=digests[2])
        run("openssl", "verify", "-CAfile", top[1], "-untrusted", middle[1], leaf[1])
        chain = [der(leaf[1]).hex(), der(middle[1]).hex()]
        rows.append(["chain", "shop.test", NOW, der(top[1]).hex(), ",".join(chain), "yes"])
        broken = bytearray(der(leaf[1]))
        broken[-5] ^= 1
        rows.append(["chain", "shop.test", NOW, der(top[1]).hex(), ",".join([bytes(broken).hex(), chain[1]]), "BadChain"])
    # CertificateVerify с SHA-384 / SHA-512: ECDSA P-384 (1283), RSA-PSS (2053 — соль 48, 2054 — соль 64)
    rsa_leaf = leaf
    ec_top = root(work, "root-spoken", "secp384r1", "sha384")
    ec_leaf = issued(work, "leaf-spoken", "secp384r1", ec_top, LEAF, digest="sha384")
    for holder, scheme, hashed, sign in [(ec_leaf, "1283", "sha384", []),
                                          (rsa_leaf, "2053", "sha384", ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:48"]),
                                          (rsa_leaf, "2054", "sha512", ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:64"])]:
        digest = os.urandom(48)
        message = os.path.join(work, "spoken-" + scheme)
        open(message, "wb").write(SPOKEN + digest)
        signature = run("openssl", "dgst", "-" + hashed, "-sign", holder[0], *sign, message)
        pub = os.path.join(work, "pub-" + scheme)
        run("openssl", "pkey", "-in", holder[0], "-pubout", "-out", pub)
        sigfile = os.path.join(work, "sig-" + scheme)
        open(sigfile, "wb").write(signature)
        run("openssl", "dgst", "-" + hashed, "-verify", pub, *sign, "-signature", sigfile, message)
        rows.append(["spoken", der(holder[1]).hex(), scheme, signature.hex(), digest.hex(), "yes"])
        rows.append(["spoken", der(holder[1]).hex(), scheme, signature.hex(), os.urandom(48).hex(), "BadServerSignature"])
    # не поддержано: ключ P-521 у корня (кривая)
    top = root(work, "root-521", "secp521r1", "sha512")
    leaf = issued(work, "leaf-521", "prime256v1", top, LEAF, digest="sha512")
    rows.append(["chain", "shop.test", NOW, der(top[1]).hex(), der(leaf[1]).hex(), "Unsupported"])

lines = ["-- cases — эталоны для trust (делает workbench/references/trust.py, руками не править).", "", "CASES = ["]
for i, row in enumerate(rows):
    tail = "," if i < len(rows) - 1 else ""
    lines.append("    [" + ", ".join('"' + v + '"' for v in row) + "]" + tail)
lines.append("]")
lines.append("")
os.makedirs(HERE, exist_ok=True)
with open(os.path.join(HERE, "cases.saltic"), "w") as out:
    out.write("\n".join(lines))
print("trust: случаев", len(rows), "→", os.path.join(HERE, "cases.saltic"))
