export const maxBytes = 1024 * 1024;
export interface Opened { format: string; recipient: boolean; count: number; text: string; references: string | null }
export interface Links {
  items: {index:number; name:string; scheme:string; uri:string|null; errors:string[]; notes:string[]}[];
  plain:string;
  encoded:string;
  omitted:string[];
}
export interface Job {
  action: 'open' | 'create' | 'share';
  input: Uint8Array;
  secret: Uint8Array;
  access: 'open' | 'password' | 'recipient';
}
export type Reply = {links: Links} | { ready: true } | { error: string } | { opened: Opened } | { encoded: Uint8Array<ArrayBuffer> };

export const messages: Record<string, string> = {
  Size: 'Use a file or configuration of 1 MiB or less, including export data.',
  Json: 'Check the JSON syntax, nesting and number sizes. Each field name must be unique.',
  Profiles: 'Include a configs array with 1 to 2,000 nonempty configuration objects.',
  Encoding: 'An encoded field is invalid. Check that the export is complete.',
  Format: 'This file has no recognized NPV header. To use plain JSON, choose Create file.',
  LegacyKey: 'Encrypted NPVT1 requires a legacy application key. Confglass can read an already decoded profile in JSON.',
  LegacySubscriptionKey: 'Encrypted NPVTSUB1 subscriptions require a legacy application key. Confglass can read an already decoded profile list in JSON.',
  RecipientV0: 'NPVS v0 recipient file. Confglass supports recipient keys for signed v1 and compact v5 only.',
  MixedMode: 'This file lists multiple protection methods. Confglass cannot verify this combination.',
  PrivateKey: 'Use your P-256 private key in Base64 or Base64url. Supply the 32-byte scalar or unencrypted PKCS#8 (PEM or Base64 DER).',
  PublicKey: 'Use the recipient’s P-256 public key in Base64 or Base64url (SEC1 format).',
  KeyMismatch: 'This private key does not match any recipient of this file.',
  Signature: 'The file signature or creator fingerprint is invalid. Ask the creator for a fresh export.',
  RecipientAuth: 'The encrypted data failed authentication. Check the original file.',
  Policy: 'Confglass cannot confirm the usage restrictions on this file. Open it in NPV Tunnel.',
  Issuer: 'This file points to a retired issuer service and contains no local configuration. No connection was made. Ask the creator for a new file.',
  Version: 'This NPV version is unsupported. Try an open NPVO1 export or a password-protected NPVS v0, v1 or v5 file.',
  Damaged: 'This file is incomplete or malformed. Export a fresh copy and try again.',
  Password: 'Enter the creator password.',
  PasswordSize: 'Use a password of at most 1,024 UTF-8 bytes.',
  Authentication: 'Incorrect password or damaged file. Check the password and the original export.',
  UnsupportedKdf: 'This password format or its processing cost is unsupported.',
  Entropy: 'Secure randomness is unavailable. Reload in a modern browser over HTTPS.',
  Worker: 'The local processor could not start. Reload the page and check that WebAssembly is enabled.',
  Read: 'The browser could not read this file. Choose it again.',
  Count: 'Choose one file at a time.',
  Failure: 'Processing failed. Clear the file and try a fresh export.'
};
