import { createHash } from "node:crypto";
import { test, expect } from "@playwright/test";

// prettier-ignore
const properties = {
  "ECDSA (ES256) - deprecated":      ["alg", "use", "kid", "kty", "crv", "x", "y", "d"],
  "ECDSA (ES384)":                   ["alg", "use", "kid", "kty", "crv", "x", "y", "d"],
  "ECDSA (ES512)":                   ["alg", "use", "kid", "kty", "crv", "x", "y", "d"],
  "EdDSA - deprecated":              ["alg", "use", "kid", "kty", "crv", "x", "d"],
  "Ed25519 - deprecated":            ["alg", "use", "kid", "kty", "crv", "x", "d"],
  "ML-DSA-44":                       ["alg", "use", "kid", "kty", "pub", "priv"],
  "ML-DSA-65":                       ["alg", "use", "kid", "kty", "pub", "priv"],
  "ML-DSA-87":                       ["alg", "use", "kid", "kty", "pub", "priv"],
  "RSASSA-PKCS1-v1_5 (RS256)":       ["alg", "use", "kid", "kty", "e", "n", "d", "p", "q", "dp", "dq", "qi"],
  "RSASSA-PKCS1-v1_5 (RS384)":       ["alg", "use", "kid", "kty", "e", "n", "d", "p", "q", "dp", "dq", "qi"],
  "RSASSA-PKCS1-v1_5 (RS512)":       ["alg", "use", "kid", "kty", "e", "n", "d", "p", "q", "dp", "dq", "qi"],
  "RSASSA-PSS (PS256)":              ["alg", "use", "kid", "kty", "e", "n", "d", "p", "q", "dp", "dq", "qi"],
  "RSASSA-PSS (PS384)":              ["alg", "use", "kid", "kty", "e", "n", "d", "p", "q", "dp", "dq", "qi"],
  "RSASSA-PSS (PS512)":              ["alg", "use", "kid", "kty", "e", "n", "d", "p", "q", "dp", "dq", "qi"],
  "ECDH-ES":                         ["alg", "use", "kid", "kty", "crv", "x", "y", "d"],
  "ECDH-ES+A128KW":                  ["alg", "use", "kid", "kty", "crv", "x", "y", "d"],
  "ECDH-ES+A192KW":                  ["alg", "use", "kid", "kty", "crv", "x", "y", "d"],
  "ECDH-ES+A256KW":                  ["alg", "use", "kid", "kty", "crv", "x", "y", "d"],
  "RSA-OAEP - deprecated":           ["alg", "use", "kid", "kty", "e", "n", "d", "p", "q", "dp", "dq", "qi"],
  "RSA-OAEP-256":                    ["alg", "use", "kid", "kty", "e", "n", "d", "p", "q", "dp", "dq", "qi"],
  "RSA-OAEP-384":                    ["alg", "use", "kid", "kty", "e", "n", "d", "p", "q", "dp", "dq", "qi"],
  "RSA-OAEP-512":                    ["alg", "use", "kid", "kty", "e", "n", "d", "p", "q", "dp", "dq", "qi"],
};
// prettier-ignore-end

const MLDSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

const unsupported: Record<string, Record<string, string[]>> = {
  linux:  { firefox: MLDSA, webkit: MLDSA },
  darwin: { firefox: MLDSA, webkit: MLDSA },
  win32:  { firefox: MLDSA, webkit: MLDSA },
};

function escapeRegExp(value: string) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

for (const [algorithm, expected] of Object.entries(properties)) {
  test(`${algorithm} has ${expected}`, async ({ page, browserName }) => {
    await page.goto("/");

    const select = page.getByLabel("Algorithm");
    await expect(select).toHaveAttribute("aria-busy", "false");

    const supported =
      !unsupported[process.platform]?.[browserName]?.includes(algorithm);
    const option = select.locator("option", {
      hasText: new RegExp(`^${escapeRegExp(algorithm)}( - unsupported)?$`),
    });
    if (!supported) {
      await expect(option).toHaveText(`${algorithm} - unsupported`);
      await expect(option).toHaveJSProperty("disabled", true);
      test.skip(true, `${algorithm} is not supported`);
    }
    await expect(option).toHaveText(algorithm);
    await expect(option).toHaveJSProperty("disabled", false);

    await select.selectOption({ label: algorithm });
    await page.getByLabel("Generate").click();

    const jwk = await page
      .getByLabel("Private Key")
      .getByText(/./)
      .inputValue()
      .then(JSON.parse);

    for (const property of expected) {
      expect(jwk).toHaveProperty(property, expect.stringMatching(/./));
    }

    expect(Object.keys(jwk)).toHaveLength(expected.length);
  });
}

test("ES384 is selected by default", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByLabel("Algorithm")).toHaveValue("ES384");
});

test("Curve is enabled only for ECDH-ES", async ({ page }) => {
  await page.goto("/");
  const algorithm = page.getByLabel("Algorithm");
  const curve = page.getByLabel("Curve");
  await expect(curve).toBeDisabled();
  await algorithm.selectOption({ label: "ECDH-ES" });
  await expect(curve).toBeEnabled();
  await expect(curve).toHaveValue("P-384");
  await algorithm.selectOption({ label: "RSA-OAEP - deprecated" });
  await expect(curve).toBeDisabled();
});

// prettier-ignore
const curves = {
  "P-256": ["alg", "use", "kid", "kty", "crv", "x", "y", "d"],
  "P-384": ["alg", "use", "kid", "kty", "crv", "x", "y", "d"],
  "P-521": ["alg", "use", "kid", "kty", "crv", "x", "y", "d"],
  X25519:  ["alg", "use", "kid", "kty", "crv", "x", "d"],
};

for (const algorithm of [
  "ECDH-ES",
  "ECDH-ES+A128KW",
  "ECDH-ES+A192KW",
  "ECDH-ES+A256KW",
]) {
  for (const [crv, expected] of Object.entries(curves)) {
    test(`${algorithm} with ${crv} has ${expected}`, async ({ page }) => {
      await page.goto("/");
      await page.getByLabel("Algorithm").selectOption({ label: algorithm });

      const curve = page.getByLabel("Curve");
      await expect(curve).toHaveAttribute("aria-busy", "false");
      const option = curve.locator(`option[value="${crv}"]`);
      test.skip(
        await option.evaluate((o: HTMLOptionElement) => o.disabled),
        `${crv} is not supported`,
      );
      await curve.selectOption(crv);
      await page.getByLabel("Generate").click();

      const jwk = await page
        .getByLabel("Private Key")
        .getByText(/./)
        .inputValue()
        .then(JSON.parse);

      expect(jwk).toHaveProperty("crv", crv);
      for (const property of expected) {
        expect(jwk).toHaveProperty(property, expect.stringMatching(/./));
      }
      expect(Object.keys(jwk)).toHaveLength(expected.length);
    });
  }
}

test("Modulus Length is enabled only for RSA", async ({ page }) => {
  await page.goto("/");
  const algorithm = page.getByLabel("Algorithm");
  const modulusLength = page.getByLabel("Modulus Length");
  await expect(modulusLength).toBeDisabled();
  for (const label of [
    "RSASSA-PKCS1-v1_5 (RS256)",
    "RSASSA-PSS (PS256)",
    "RSA-OAEP - deprecated",
  ]) {
    await algorithm.selectOption({ label });
    await expect(modulusLength).toBeEnabled();
    await expect(modulusLength).toHaveValue("3072");
  }
  await algorithm.selectOption({ label: "ECDH-ES" });
  await expect(modulusLength).toBeDisabled();
});

for (const algorithm of [
  "RSASSA-PKCS1-v1_5 (RS256)",
  "RSASSA-PSS (PS256)",
  "RSA-OAEP - deprecated",
]) {
  for (const bits of [2048, 3072, 4096]) {
    test(`${algorithm} with ${bits} bits`, async ({ page }) => {
      await page.goto("/");
      await page.getByLabel("Algorithm").selectOption({ label: algorithm });
      await page.getByLabel("Modulus Length").selectOption(String(bits));
      await page.getByLabel("Generate").click();

      const jwk = await page
        .getByLabel("Private Key")
        .getByText(/./)
        .inputValue()
        .then(JSON.parse);

      expect(Buffer.from(jwk.n, "base64url")).toHaveLength(bits / 8);
    });
  }
}

for (const [algorithm, option, value] of [
  ["RS256", "Modulus Length", "3072"],
  ["ECDH-ES", "Curve", "P-384"],
]) {
  test(`${option} is enabled for ${algorithm} after going back`, async ({
    page,
  }) => {
    await page.goto("/");
    await page.getByLabel("Algorithm").selectOption(algorithm);
    await page.goto("about:blank");
    await page.goBack();
    // Not every browser restores the selection
    if ((await page.getByLabel("Algorithm").inputValue()) !== algorithm) return;
    await expect(page.getByLabel(option)).toBeEnabled();
    await expect(page.getByLabel(option)).toHaveValue(value);
  });
}

test("SHA-3 Key IDs are disabled only if unsupported", async ({ page }) => {
  await page.goto("/");
  const select = page.getByLabel("Key ID");
  await expect(select).toHaveAttribute("aria-busy", "false");
  for (const bits of [256, 384, 512]) {
    const supported = await page.evaluate(
      (name) =>
        crypto.subtle.digest(name, new Uint8Array()).then(
          () => true,
          () => false,
        ),
      `SHA3-${bits}`,
    );
    for (const method of ["rfc7638", "rfc9278"]) {
      const option = select.locator(`option[value="${method}-sha3-${bits}"]`);
      await expect(option).toHaveJSProperty("disabled", !supported);
    }
  }
});

for (const bits of [256, 384, 512]) {
  test(`Key ID is the SHA3-${bits} thumbprint`, async ({ page }) => {
    // Emulate SHA-3, which not every browser supports
    await page.exposeFunction("sha3", (name: string, data: number[]) => [
      ...createHash(name.toLowerCase()).update(Uint8Array.from(data)).digest(),
    ]);
    await page.addInitScript(() => {
      const digest = crypto.subtle.digest.bind(crypto.subtle);
      crypto.subtle.digest = async (name, data) => {
        if (!String(name).startsWith("SHA3-")) return digest(name, data);
        const bytes = Array.from(new Uint8Array(data as Uint8Array));
        return Uint8Array.from(await (window as any).sha3(name, bytes)).buffer;
      };
    });
    await page.goto("/");
    const select = page.getByLabel("Key ID");
    await expect(select).toHaveAttribute("aria-busy", "false");

    for (const [method, prefix] of [
      ["rfc7638", ""],
      ["rfc9278", `urn:ietf:params:oauth:jwk-thumbprint:sha3-${bits}:`],
    ]) {
      await select.selectOption(`${method}-sha3-${bits}`);
      await page.getByLabel("Generate").click();
      const output = page.getByLabel("Public Key");
      await expect(output).toHaveText(
        prefix ? /"kid": "urn:/ : /"kid": "(?!urn:)/,
      );
      const { kid, crv, kty, x, y } = JSON.parse(await output.inputValue());
      const thumbprint = createHash(`sha3-${bits}`)
        .update(JSON.stringify({ crv, kty, x, y }))
        .digest("base64url");
      expect(kid).toBe(prefix + thumbprint);
    }
  });
}

test("generated keys are not editable", async ({ page }) => {
  await page.goto("/");
  for (const label of ["Private Key", "Public Key"]) {
    await expect(page.getByLabel(label)).not.toBeEditable();
  }
});
