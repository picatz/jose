import { createVerifier } from "../clients/verifier.mjs";

export function subject(key: Uint8Array, token: string): string | null {
  const verifier = createVerifier(key, "https://issuer.example", "orders");
  try {
    return verifier.subject(token);
  } finally {
    verifier.close();
  }
}
