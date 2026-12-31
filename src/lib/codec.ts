export const maxBytes = 1024 * 1024;
export interface Opened { format: string; count: number; text: string; references: string | null }
export interface Job {
  action: 'open' | 'create';
  input: Uint8Array;
  secret: Uint8Array;
  protect: boolean;
}
export type Reply = { ready: true } | { error: string } | { opened: Opened } | { encoded: Uint8Array<ArrayBuffer> };

export const messages: Record<string, string> = {
  Size: 'Use a file or configuration of 1 MiB or less, including export data.',
  Json: 'Check the JSON syntax, nesting and number sizes. Each field name must be unique.',
  Profiles: 'Include a configs array with 1 to 2,000 nonempty configuration objects.',
  Encoding: 'An encoded field is invalid. Check that the export is complete.',
  Format: 'This file has no recognized NPV header. To use plain JSON, choose Create file.',
  LegacyKey: 'Legacy NPVT requires an application key. This version of Confglass cannot open or create legacy files.',
  AppKey: 'This export needs an NPV application key. Ask the creator for an open or password-protected export.',
  RecipientKey: 'This export needs a recipient private key. Use NPV Tunnel on the intended device.',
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
