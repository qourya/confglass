# Confglass sharing format v1

This format belongs to the **Encryption** page. Any copy of Confglass can read a message from another copy without credentials. There is no backend, account, remote key or revocation. A compatible independent implementation can also create messages. The application cannot verify who created them.

## Wire format

| Bytes | Meaning |
| --- | --- |
| 0–7 | ASCII CGLASS, NUL, version byte 1 |
| 8 | Mode byte 0 for a file or 1 for UTF-8 text |
| 9–40 | 32 random salt bytes |
| 41–52 | 12 random nonce bytes |
| 53 onward | AES-256-GCM ciphertext followed by its 16-byte tag |

The complete 53-byte header is GCM associated data. The worker obtains all 44 random bytes from the browser for each new message. HKDF-SHA256 uses the salt and the public input material `Confglass public sharing format` with info `Confglass/v1/AES-256-GCM` to derive the 32-byte key. Both strings are UTF-8. These are public interoperability constants. They provide no exclusive access to the application.

A binary envelope uses the .cglass extension. A text token is `cg1.` followed by unpadded Base64url of the text-mode envelope. A reader rejects malformed frames, other versions, crossed modes and invalid authentication tags. Size limits before encryption are 1 MiB for text and 16 MiB for files. Text mode uses browser text-area line endings. Use file mode for exact byte preservation. A filename remains visible and outside the envelope. Never execute untrusted contents.

The page reports format and authentication errors inline. Navigating to the other tool terminates the worker. Keys and input buffers are cleared where practical. Browser-managed strings, copies on disk, extensions and clipboard synchronization are outside this guarantee.
