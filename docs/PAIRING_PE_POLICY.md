# Bounded public PE structural policy

The Python preview inspector and native public record parser apply the same
first-party structural policy. The shared declarative regression corpus is
`resources/test-fixtures/pe-structure-v1.json`. Each parser constructs its own
baseline and applies identical public-byte mutations. No fixture is executed.

- AMD64 PE32+ images are bounded to 128 MiB and require a complete DOS header.
- The PE header starts after the DOS header. Section counts range from 1 to 96.
- The optional header ranges from 112 to 4096 bytes. Its directory count must
  fit the header and remain at most 16. The complete section table must fit
  SizeOfHeaders, which must fit the file.
- File alignment is a power of two from 512 to 65536. Section alignment is a
  power of two at least file alignment. Header and image sizes are aligned.
- Nonempty raw extents are aligned, wholly file-backed, outside headers and
  disjoint. Zero-sized raw pointers must still remain within the file.
- Virtual extents use the maximum of raw and virtual size. Nonempty extents
  are aligned, outside headers, disjoint and within SizeOfImage and u32 bounds.
- Exactly one `.mshpair` section has virtual size 1024, raw size at least 1024,
  initialized readable data flags and no executable or writable flags.
- Preview inspection additionally requires the exact unprovisioned record.
  Import descriptors and names have bounded, section-backed reads.

This policy supplies bounded structural acceptance for Marshal's generated
images. It is a deliberately constrained first-party profile. It does not
establish general Windows loader equivalence or validate cryptographic strength.

The field definitions come from Microsoft's published
[PE format documentation](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).
The acceptance limits above are Marshal decisions under ADR-0020.
