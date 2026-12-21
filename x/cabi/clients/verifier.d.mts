export function createVerifier(publicKey: Uint8Array, issuer: string, audience: string): {
  subject(token: string): string | null;
  close(): void;
};
