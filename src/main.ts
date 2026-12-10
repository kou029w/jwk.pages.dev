import "@fogtype/css";
import {
  calculateJwkThumbprint,
  calculateJwkThumbprintUri,
  exportJWK,
  generateKeyPair,
} from "jose";

const form = document.querySelector("form") as HTMLFormElement;
const publicKeyOutput = document.querySelector("#public") as HTMLPreElement;
const privateKeyOutput = document.querySelector("#private") as HTMLPreElement;

// ECDH-ES keys are EC by default, or OKP when X25519 is selected
const algorithms: Record<
  string,
  { kty: "EC" | "OKP" | "AKP" | "RSA"; use: "sig" | "enc" }
> = {
  ES256: { kty: "EC", use: "sig" },
  ES384: { kty: "EC", use: "sig" },
  ES512: { kty: "EC", use: "sig" },
  EdDSA: { kty: "OKP", use: "sig" },
  Ed25519: { kty: "OKP", use: "sig" },
  "ML-DSA-44": { kty: "AKP", use: "sig" },
  "ML-DSA-65": { kty: "AKP", use: "sig" },
  "ML-DSA-87": { kty: "AKP", use: "sig" },
  RS256: { kty: "RSA", use: "sig" },
  RS384: { kty: "RSA", use: "sig" },
  RS512: { kty: "RSA", use: "sig" },
  PS256: { kty: "RSA", use: "sig" },
  PS384: { kty: "RSA", use: "sig" },
  PS512: { kty: "RSA", use: "sig" },
  "ECDH-ES": { kty: "EC", use: "enc" },
  "ECDH-ES+A128KW": { kty: "EC", use: "enc" },
  "ECDH-ES+A192KW": { kty: "EC", use: "enc" },
  "ECDH-ES+A256KW": { kty: "EC", use: "enc" },
  "RSA-OAEP": { kty: "RSA", use: "enc" },
  "RSA-OAEP-256": { kty: "RSA", use: "enc" },
  "RSA-OAEP-384": { kty: "RSA", use: "enc" },
  "RSA-OAEP-512": { kty: "RSA", use: "enc" },
};

function hasCurveOption(alg: string) {
  const { kty, use } = algorithms[alg] ?? {};
  return kty === "EC" && use === "enc";
}

function hasModulusLengthOption(alg: string) {
  return algorithms[alg]?.kty === "RSA";
}

async function onSubmit(e: SubmitEvent) {
  e.preventDefault();
  const data = new FormData(form);
  const alg = data.get("alg") as string;
  const { use } = algorithms[alg];
  const { privateKey, publicKey } = await generateKeyPair(alg, {
    extractable: true,
    ...(hasCurveOption(alg) && { crv: data.get("crv") as string }),
    ...(hasModulusLengthOption(alg) && {
      modulusLength: Number(data.get("modulus-length")),
    }),
  });
  const jwk = await exportJWK(privateKey);
  const createKid = {
    "rfc7638-s256": () => calculateJwkThumbprint(jwk, "sha256"),
    "rfc7638-s384": () => calculateJwkThumbprint(jwk, "sha384"),
    "rfc7638-s512": () => calculateJwkThumbprint(jwk, "sha512"),
    "rfc9278-s256": () => calculateJwkThumbprintUri(jwk, "sha256"),
    "rfc9278-s384": () => calculateJwkThumbprintUri(jwk, "sha384"),
    "rfc9278-s512": () => calculateJwkThumbprintUri(jwk, "sha512"),
    uuid: () => crypto.randomUUID(),
    "uuid-uri": () => `urn:uuid:${crypto.randomUUID()}`,
    "unix-timestamp": () => String(Math.floor(new Date().getTime() / 1_000)),
    "ecma-timestamp": () => String(new Date().getTime()),
    "date-time": () => new Date().toISOString(),
  }[data.get("kid-method") as string];
  const kid = await createKid?.();
  privateKeyOutput.textContent = JSON.stringify(
    { alg, use, kid, ...jwk },
    null,
    "  ",
  );
  publicKeyOutput.textContent = JSON.stringify(
    { alg, use, kid, ...(await exportJWK(publicKey)) },
    null,
    "  ",
  );
}

const webCryptoAlgorithm: Record<string, string> = {
  EdDSA: "Ed25519",
  Ed25519: "Ed25519",
  "ML-DSA-44": "ML-DSA-44",
  "ML-DSA-65": "ML-DSA-65",
  "ML-DSA-87": "ML-DSA-87",
};

async function isSupported(name: string, usages: KeyUsage[]) {
  try {
    await crypto.subtle.generateKey({ name }, false, usages);
    return true;
  } catch {
    return false;
  }
}

async function disableUnsupportedAlgorithms() {
  const select = form.elements.namedItem("alg") as HTMLSelectElement;
  select.setAttribute("aria-busy", "true");
  try {
    await Promise.all(
      Array.from(select.options).map(async (option) => {
        const name = webCryptoAlgorithm[option.value];
        if (!name || (await isSupported(name, ["sign", "verify"]))) return;
        option.disabled = true;
        option.textContent += " - unsupported";
      }),
    );
  } finally {
    select.setAttribute("aria-busy", "false");
  }
}

async function disableUnsupportedCurves() {
  const select = form.elements.namedItem("crv") as HTMLSelectElement;
  const option = Array.from(select.options).find((o) => o.value === "X25519");
  if (!option || (await isSupported("X25519", ["deriveBits"]))) return;
  option.disabled = true;
  option.textContent += " - unsupported";
}

function updateOptions() {
  const alg = form.elements.namedItem("alg") as HTMLSelectElement;
  const crv = form.elements.namedItem("crv") as HTMLSelectElement;
  const modulusLength = form.elements.namedItem(
    "modulus-length",
  ) as HTMLSelectElement;
  crv.disabled = !hasCurveOption(alg.value);
  modulusLength.disabled = !hasModulusLengthOption(alg.value);
}

form?.addEventListener("submit", onSubmit);
(form.elements.namedItem("alg") as HTMLSelectElement).addEventListener(
  "change",
  updateOptions,
);
updateOptions();
disableUnsupportedAlgorithms();
disableUnsupportedCurves();
