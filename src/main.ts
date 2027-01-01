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

type Option = "crv" | "modulus-length";

const algorithms: Record<string, { use: "sig" | "enc"; options?: Option[] }> = {
  ES256: { use: "sig" },
  ES384: { use: "sig" },
  ES512: { use: "sig" },
  EdDSA: { use: "sig" },
  Ed25519: { use: "sig" },
  "ML-DSA-44": { use: "sig" },
  "ML-DSA-65": { use: "sig" },
  "ML-DSA-87": { use: "sig" },
  RS256: { use: "sig", options: ["modulus-length"] },
  RS384: { use: "sig", options: ["modulus-length"] },
  RS512: { use: "sig", options: ["modulus-length"] },
  PS256: { use: "sig", options: ["modulus-length"] },
  PS384: { use: "sig", options: ["modulus-length"] },
  PS512: { use: "sig", options: ["modulus-length"] },
  "ECDH-ES": { use: "enc", options: ["crv"] },
  "ECDH-ES+A128KW": { use: "enc", options: ["crv"] },
  "ECDH-ES+A192KW": { use: "enc", options: ["crv"] },
  "ECDH-ES+A256KW": { use: "enc", options: ["crv"] },
  "RSA-OAEP": { use: "enc", options: ["modulus-length"] },
  "RSA-OAEP-256": { use: "enc", options: ["modulus-length"] },
  "RSA-OAEP-384": { use: "enc", options: ["modulus-length"] },
  "RSA-OAEP-512": { use: "enc", options: ["modulus-length"] },
};

const optionNames: Option[] = ["crv", "modulus-length"];

async function onSubmit(e: SubmitEvent) {
  e.preventDefault();
  updateOptions();
  const data = new FormData(form);
  const alg = data.get("alg") as string;
  const { use } = algorithms[alg];
  const { privateKey, publicKey } = await generateKeyPair(alg, {
    extractable: true,
    // Options not used by the algorithm are disabled and so absent from FormData
    ...(data.has("crv") && { crv: data.get("crv") as string }),
    ...(data.has("modulus-length") && {
      modulusLength: Number(data.get("modulus-length")),
    }),
  });
  const jwk = await exportJWK(privateKey);
  const createKid = {
    "rfc7638-s256": () => calculateJwkThumbprint(jwk, "sha256"),
    "rfc7638-s384": () => calculateJwkThumbprint(jwk, "sha384"),
    "rfc7638-s512": () => calculateJwkThumbprint(jwk, "sha512"),
    "rfc7638-sha3-256": () => calculateJwkThumbprint(jwk, "sha3-256"),
    "rfc7638-sha3-384": () => calculateJwkThumbprint(jwk, "sha3-384"),
    "rfc7638-sha3-512": () => calculateJwkThumbprint(jwk, "sha3-512"),
    "rfc9278-s256": () => calculateJwkThumbprintUri(jwk, "sha256"),
    "rfc9278-s384": () => calculateJwkThumbprintUri(jwk, "sha384"),
    "rfc9278-s512": () => calculateJwkThumbprintUri(jwk, "sha512"),
    "rfc9278-sha3-256": () => calculateJwkThumbprintUri(jwk, "sha3-256"),
    "rfc9278-sha3-384": () => calculateJwkThumbprintUri(jwk, "sha3-384"),
    "rfc9278-sha3-512": () => calculateJwkThumbprintUri(jwk, "sha3-512"),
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
  select.setAttribute("aria-busy", "true");
  try {
    const option = Array.from(select.options).find(
      (o) => o.value === "X25519",
    );
    if (!option || (await isSupported("X25519", ["deriveBits"]))) return;
    option.disabled = true;
    option.textContent += " - unsupported";
  } finally {
    select.setAttribute("aria-busy", "false");
  }
}

async function isDigestSupported(name: string) {
  try {
    await crypto.subtle.digest(name, new Uint8Array());
    return true;
  } catch {
    return false;
  }
}

async function disableUnsupportedKidMethods() {
  const select = form.elements.namedItem("kid-method") as HTMLSelectElement;
  select.setAttribute("aria-busy", "true");
  try {
    await Promise.all(
      Array.from(select.options).map(async (option) => {
        const name = option.value.match(/sha3-\d+$/)?.[0].toUpperCase();
        if (!name || (await isDigestSupported(name))) return;
        option.disabled = true;
        option.textContent += " - unsupported";
      }),
    );
  } finally {
    select.setAttribute("aria-busy", "false");
  }
}

function updateOptions() {
  const alg = form.elements.namedItem("alg") as HTMLSelectElement;
  const options = algorithms[alg.value]?.options ?? [];
  for (const name of optionNames) {
    const select = form.elements.namedItem(name) as HTMLSelectElement;
    select.disabled = !options.includes(name);
  }
}

form?.addEventListener("submit", onSubmit);
(form.elements.namedItem("alg") as HTMLSelectElement).addEventListener(
  "change",
  updateOptions,
);
// Browsers may restore the selected algorithm without firing a change event
window.addEventListener("pageshow", updateOptions);
updateOptions();
disableUnsupportedAlgorithms();
disableUnsupportedCurves();
disableUnsupportedKidMethods();
