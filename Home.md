
# Darkspore Asset System – Technical Specification

This document describes, from a reverse-engineering perspective, how the Darkspore executable:

- locates asset files,
- reads binary blobs into memory,
- uses `TypeDesc` / `FieldDesc` metadata to interpret those blobs,
- and ensures compatibility between the executable and asset files via layout hashes (`typeCrc`).

The goal is to replicate the original loader/parser logic **exactly** in an external tool or parser.

---

## 1. High-Level Asset Pipeline

From the engine's point of view, loading an `AssetData::Xxx` object goes through these layers:

1. **Locale / language selection**  
   - Function: `sub_7FAC90`  
   - Responsibilities:
     - Initializes `SP_App/cStringManager`
     - Determines active locale in this priority:
       1. Registry (HKLM)
       2. Command-line args (`/lo=`, `/l=`)
       3. System locale
       4. Fallback `"en"`

2. **IO / streaming layer (`SP_App`)**  
   - Central factory: `sub_51CE60("SP_App/NativeFileStream")`, which allocates and initializes objects by class name string.  
   - Relevant classes:
     - `SP_App/NativeFileStream` – wraps OS file IO
     - `SP_App/FileStream` – generic file stream
     - `SP_App/StreamDecompressionZLib` – zlib decompression stream
     - `SP_App/DatabasePackedFile` / `SP_App/DPFMemory` – package/DPF readers
   - All physical file access eventually goes through this abstraction.

3. **Asset catalog loading (`catalog_131.bin`)**  
   - Functions:
     - `sub_9CE0C0` – initializes global asset state and calls the catalog loader
     - `sub_9CD7A0` – loads and parses `catalog_131.bin`
   - The catalog is the central index of all assets:
     - Each entry describes a physical asset file (`*.Phase`, `*.Noun`, etc.),
     - with type, layout hash (`typeCrc`), CRC, source name and tags.

4. **Loading an asset file into memory**  
   - Function: `sub_9CD5F0(FileName, typeHash, &size)`  
   - Workflow:
     1. Calls `sub_9CA760(FileName, &size)` to read the entire file into memory.
     2. Resolves `TypeDesc*` via `sub_9F4370(typeHash)`.
     3. Computes `cursor = base + typeDesc->dynamicOffset`.
     4. Calls `sub_9CD2C0(base, &cursor, typeDesc, base, size)` to perform the **fix-up phase**.

   Conceptually, the file is split as:

   - `[0 .. dynamicOffset)` – fixed-layout struct (`AssetData::Xxx`) as it exists in memory
   - `[dynamicOffset .. size)` – dynamic blob area (strings, arrays, asset refs, etc.)

5. **Fix-up phase (dynamic parsing)**  
   - Function: `sub_9CD2C0(structBase, &cursor, typeDesc, bufBase, bufSize)`  
   - Walks `FieldDesc` definitions for the type and:
     - rewires string pointers to point into the dynamic blob,
     - rewires array pointers and recursively processes arrays of structs,
     - resolves asset references by name into asset objects,
     - optionally runs a per-type post-load callback.

6. **Runtime usage**  
   - After the fix-up phase, the `AssetData::Xxx` instance is considered “live”:
     - All string and array pointers are valid,
     - All asset references point to actual asset objects,
     - Type-specific post-load invariants may have been applied.

---

## 2. Type System – `TypeDesc`

Each asset type is described at runtime by a `TypeDesc`.  
Every `AssetData::Xxx` has an initialization function (e.g. `AssetData::Phase()`, `AssetData::Noun()`) that:

1. Fills a global array of `FieldDesc` for that type,
2. Calls `sub_9F4B40` to initialize the `TypeDesc`,
3. Calls `sub_9F43E0` to compute a layout hash (`layoutHash`),
4. Registers the type in a global registry.

### 2.1. Type registry – `sub_9F4370`

Signature:

```c
TypeDesc* __cdecl sub_9F4370(uint32_t typeHash);
```

Where:

- `typeHash` is an FNV-1a hash of the type name, e.g.:
  - `Hash("Phase")`,
  - `Hash("Noun")`,
  - `Hash("Condition")`, etc.

Behavior:

- Searches an internally maintained table or sorted array.
- Returns a pointer to the `TypeDesc` or `nullptr` if not found.

This is the global map `typeHash → TypeDesc*`.

### 2.2. `TypeDesc` construction – `sub_9F4B40`

Simplified signature:

```c
TypeDesc* __thiscall sub_9F4B40(
    TypeDesc* this,
    const char* typeName,
    uint32_t typeHash,
    FieldDesc* fields,
    int fieldCount,
    int dynamicOffset,
    TypeOps* ops
);
```

It performs (simplified):

- `this[0] = typeName;`
- `this[1] = typeHash;`
- `this[2] = fields;`
- `this[3] = fieldCount;`
- `this[4] = dynamicOffset;`
- `this[5] = 0;` // layout accumulator
- `sub_9F4A10(this + 6, ...)` // initializes field hash map
- `this[666] = 0;` // layoutHash (computed later)
- `this[667] = 0;` // specialMask
- `this[668] = ops;` // TypeOps (callbacks, flags)
- Links this `TypeDesc` into a global list `[669]`.

Later, `sub_9F4C50(TypeDesc* t)`:

- Iterates over all `FieldDesc` (using `t[2]` and `t[3]`),
- Builds a hash table of fields for fast lookup,
- Computes a value for `t[5]` (layout accumulator),
- Writes the bitmask of “special” fields into `t[667]`,
- Assigns each `FieldDesc` a `fieldIndex` in `f[20]`.

Then `sub_9F43E0(TypeDesc* t)`:

- Assembles a temporary buffer including:
  - `t[1]` (`typeHash`),
  - `t[4]` (`dynamicOffset`),
  - `t[5]` (layout accumulator),
  - some data from `TypeOps` (`t[668]`),
  - and a per-field mixture of type, name and aux-type hashes.
- Computes a hash (via `sub_B6EF60`) of this buffer.
- Stores it in `t[666]` → the **layout hash**.

This layout hash is what the catalog stores as `typeCrc`.

### 2.3. `TypeDesc` layout (conceptual)

In C-like pseudocode:

```c
struct TypeDesc {
    const char* typeName;      // [0] e.g. "Phase"
    uint32_t    typeHash;      // [1] FNV-1a("Phase")
    FieldDesc*  fields;        // [2] pointer to array of FieldDesc
    int         fieldCount;    // [3] number of fields
    int         dynamicOffset; // [4] offset of dynamic blob within the asset file
    int         layoutAccum;   // [5] field/size accumulator (for layout hash)

    // [6..8] – internal field hash map
    // [7]: buckets pointer
    // [8]: bucket count

    uint32_t    layoutHash;    // [666] computed layout hash (used as typeCrc)
    uint32_t    specialMask;   // [667] bitmask of non-trivial fields (f[16] != 2)
    TypeOps*    ops;           // [668] pointer to per-type callbacks/flags
    TypeDesc*   next;          // [669] next type in a global linked list
};
```

Key fields for parsing:

- `fields`, `fieldCount` – the list of `FieldDesc`,
- `dynamicOffset` – where to start reading dynamic data in the file,
- `ops` (+12 offset) – post-load callback,
- `layoutHash` – used to check compatibility with catalog entries.

---

## 3. Field Descriptors – `FieldDesc` (96 bytes)

Every `AssetData::Xxx` constructs an array of `FieldDesc`.  
Example: `AssetData::Phase()` builds `off_1183010` pointing at `"array"`, etc.

From static initializations and dynamic use in `sub_9CD2C0` and `sub_9F4C50`, the `FieldDesc` layout is:

- 24 dwords = 96 bytes.

Conceptual C struct:

```c
struct FieldDesc {
    // 0x00
    const char* typeName;     // [0] e.g. "array", "enum", "string", "bool"
    uint32_t    typeHash;     // [1] hash(typeName)
    uint32_t    fieldSize;    // [2] base size of the field (4, 8, 52, ...)

    // 0x0C
    const char* fieldName;    // [3] e.g. "gambit", "phaseType"
    uint32_t    fieldHash;    // [4] hash(fieldName)
    uint32_t    fieldOffset;  // [5] offset within the owning struct
    uint32_t    flags;        // [6] 0/1/2, influences specialMask
    void*       defaultPtr;   // [7] pointer to default/metadata

    // 0x20
    const char* auxTypeName;  // [8] e.g. "cGambitDefinition", etc.
    uint32_t    auxTypeHash;  // [9] hash(auxTypeName)
    uint32_t    auxTypeSize;  // [10] element size / nested struct size
    uint32_t    elementSize;  // [11] stride for arrays (often same as auxTypeSize)

    // 0x30
    uint32_t    countOffset;  // [12] offset of count field (relative to fieldOffset)
    uint32_t    editMeta;     // [13] pointer to editor metadata or zero
    uint32_t    editKind;     // [14] kind for editor (e.g. 3 = enum dropdown)
    uint32_t    unk15;        // [15] reserved

    // 0x40
    uint32_t    fieldCategory;// [16] used for bitmask (if != 2 → bit on)
    uint32_t    unk17;        // [17] reserved
    uint32_t    unk18;        // [18] reserved

    // 0x4C
    uint32_t    fieldIndex;   // [19] index assigned in `sub_9F4C50`
    uint32_t    unk20;        // [20]
    uint32_t    unk21;        // [21]
    uint32_t    unk22;        // [22]
    uint32_t    unk23;        // [23]
};
```

Confirmed uses:

- In `sub_9CD2C0`:

  - `f = (FieldDesc*)((uint8_t*)typeDesc->fields + i*96);`
  - `f[1]` = `typeHash`
  - `f[5]` = `fieldOffset`
  - `f[10]` = `auxTypeHash`
  - `f[11]` = `elementSize` / `auxTypeSize`
  - `f[12]` = `countOffset`

- In `sub_9F4C50`:

  - `f[16]` influences `TypeDesc.specialMask` (bitmask of fields where `f[16] != 2`)
  - `f[20]` holds the field's sequential index.

For parsing, the key members are:

- `typeHash`, `fieldOffset`,
- `auxTypeHash`, `elementSize`, `countOffset`.

---

## 4. “Complex” Types – `sub_9C85A0` and `sub_9C8660`

The loader needs to know whether a type is “complex” (contains dynamic fields) in order to decide how to handle arrays of that type.

- `sub_9C85A0(typeHash)`:
  - Resolves `TypeDesc* t = sub_9F4370(typeHash)`.
  - If found, calls `sub_9C8660(t)`.
  - If not found, directly compares `typeHash` to special constants (string, asset ref, etc.) to decide.

- `sub_9C8660(TypeDesc* t)`:
  - Checks `TypeOps` at `t[668]`:
    - if `ops[2]`, `ops[3]` or `ops[5]` are non-zero, returns `true` (complex).
  - If not, iterates all `FieldDesc`:
    - if a field is an array (`typeHash` == hash("array")), recursively checks `auxTypeHash`,
    - for other fields, calls `sub_9C85A0(field.typeHash)`.

Result:

- `IsComplexType(t)` is essentially: _does this type contain dynamic content that requires recursive parsing (strings, arrays, nested assets)?_

This is only used when parsing arrays of structs (see below).

---

## 5. Phase 0: IO – `sub_9CA760`

`sub_9CA760(FileName, &size)` reads a file fully into the game's global heap.

Two modes:

1. **Virtual filesystem / DPF** active:
   - Uses a vtable-based resource system (`sub_7B3600`, etc.).
   - Calls vtable methods to:
     - open a resource by name,
     - query its size,
     - read its content.

2. **Fallback / direct file IO**:
   - Uses `fopen(FileName, "rb")`, `fseek`, `ftell`, `fread`.
   - Allocation is done via a custom `GlobalHeapAlloc(size)` function.

In all cases:

- `*size` is set to the full size of the file,
- return value is `base` – a pointer to the allocated buffer with file contents.

This `base` becomes the `structBase` passed to the parsing phase.

---

## 6. Phase 1: Fixed Struct – `sub_9CD5F0`

`sub_9CD5F0(FileName, typeHash, &size)` is a high-level loader for single assets.

Workflow:

1. Calls `base = sub_9CA760(FileName, &size)`.
2. Resolves `TypeDesc* t = sub_9F4370(typeHash)`.
3. Sets `cursor = base + t->dynamicOffset`.
4. Calls:

   ```c
   sub_9CD2C0(base, &cursor, t, base, size);
   ```

5. If `sub_9CD2C0` fails, frees `base` and returns `nullptr`.

There is no explicit “phase 1 parser” function:

- The fixed part of the struct is expected to be **binary-compatible** with the in-memory layout of `AssetData::Xxx`,
- Meaning `[0 .. t->dynamicOffset)` of the file is treated as the fixed struct instance.

The fix-up phase then operates on top of this raw struct.

---

## 7. Phase 2: Dynamic Parsing – `sub_9CD2C0`

Signature (simplified):

```c
bool __cdecl sub_9CD2C0(
    uint8_t* structBase,
    uint8_t** cursor,
    TypeDesc* typeDesc,
    uint8_t* bufBase,
    size_t   bufSize
);
```

Conceptual behavior:

1. If `typeDesc->fieldCount <= 0`:
   - Calls the per-type post-load callback (if any),
   - Returns success.

2. Otherwise, loops over all fields:

   ```c
   for (int i = 0; i < typeDesc->fieldCount; ++i) {
       FieldDesc* f = (FieldDesc*)((uint8_t*)typeDesc->fields + i*96);
       uint8_t* fieldAddr = structBase + f->fieldOffset;

       // Case 1: embedded struct with its own TypeDesc
       if (TypeDesc* sub = LookupType(f->typeHash)) {
           ParseStruct(fieldAddr, cursor, sub, bufBase, bufSize);
           continue;
       }

       // Case 2: special type via hardcoded typeHash
       switch (f->typeHash) {
           ...
       }
   }
   ```

3. At the end, calls the post-load callback:

   - `TypeOps* ops = typeDesc->ops;`
   - if `ops && ops->onPostLoad`, calls `ops->onPostLoad(structBase)`.

### 7.1. Special cases by `typeHash`

The core of `sub_9CD2C0` is a `switch` on `f->typeHash` for “magical” types.  
Below is the behavior grouped logically.

#### 7.1.1. Asset reference (`0x9C617503`)

Field semantics:

- Static:
  - The field at `structBase + f->fieldOffset` is an integer interpreted as:
    - `0` → no asset reference,
    - non-zero → there is a reference; must read a name from the blob.
- Dynamic:
  - Blob contains a null-terminated string with the asset name.

Logic:

```c
Asset** outPtr = (Asset**)(structBase + f->fieldOffset);
// Note: in the decompiled code, *outPtr is used as presence flag and later becomes the asset pointer.

if (!*outPtr) {
    // No reference; do not consume anything
} else {
    const char* name = (const char*)(*cursor);
    Asset* a = FindAsset(name);
    if (!a) {
        a = CreateAsset(name);
        if (!a) return false;
        a->state22 = 5; // internal loader state
    }
    if (a->state20 <= 2) a->state20 = 1;
    if (a->state21 <= 1) a->state21 = 1;

    *outPtr = a;
    *cursor += strlen(name) + 1;
}
```

Practical interpretation:

- This is a **strong reference** to another asset, by name.
- The fixed struct encodes only presence/non-presence; the dynamic blob holds the actual name string.

#### 7.1.2. Struct blob via pointer (`0x71AB5182u`)

Field semantics:

- Static:
  - The field at `structBase + f->fieldOffset` behaves as a `void*` (or `uint32_t` used as presence flag).
- Dynamic:
  - The blob contains a fixed-size struct (`f->auxTypeSize` bytes),
  - Followed by any extra dynamic data for that nested struct.

Logic:

```c
uint8_t** outPtr = (uint8_t**)(structBase + f->fieldOffset);
if (*outPtr) {
    *outPtr = *cursor;
    *cursor += f->auxTypeSize; // consume fixed struct blob

    TypeDesc* sub = LookupType(f->auxTypeHash);
    if (sub) {
        ParseStruct(*outPtr, cursor, sub, bufBase, bufSize);
    }
}
```

This corresponds to “struct pointed-to but stored inline in the dynamic blob”.

#### 7.1.3. Strings

There are three distinct type hashes used for string-like fields:

1. `0x46842E82u` – Simple string:

   ```c
   char** p = (char**)(structBase + f->fieldOffset);
   if (*p) {
       const char* s = (const char*)(*cursor);
       *p = (char*)(*cursor);
       *cursor += strlen(s) + 1;
   }
   ```

2. `488632598` – Pair of strings:

   ```c
   char** p = (char**)(structBase + f->fieldOffset);
   if (p[0]) {
       const char* s0 = (const char*)(*cursor);
       p[0] = (char*)(*cursor);
       *cursor += strlen(s0) + 1;
   }
   if (p[1]) {
       const char* s1 = (const char*)(*cursor);
       p[1] = (char*)(*cursor);
       *cursor += strlen(s1) + 1;
   }
   ```

3. `434268429` – Alternate single string type:

   - Behavior is identical to the simple string case,
   - But this hash is **also** used as the `auxTypeHash` for arrays of strings.

In all three cases:

- The string pointer in the struct is made to point directly into the dynamic blob.
- The blob stores null-terminated strings, one after another.

#### 7.1.4. Dynamic arrays (`1432145396` – `"array"`)

For array fields:

- Static:
  - At `structBase + f->fieldOffset` there is a pointer (which will be set to the array data within the blob).
  - At `structBase + f->fieldOffset + f->countOffset` there is a `uint32_t` count.

- Dynamic:
  - The blob contains a contiguous block of `count * f->elementSize` bytes.
  - After that, for “complex” element types, additional data is stored (strings/arrays within each element).

Logic:

```c
uint8_t** arrayPtr = (uint8_t**)(structBase + f->fieldOffset);
uint32_t* countPtr = (uint32_t*)(structBase + f->fieldOffset + f->countOffset);

uint32_t count = *countPtr;
if (!count) {
    *arrayPtr = nullptr;
} else {
    uint8_t* elemBase = *cursor;
    *arrayPtr = elemBase;
    *cursor += count * f->elementSize;

    TypeDesc* elemType = LookupType(f->auxTypeHash);

    if (elemType && IsComplexType(elemType)) {
        // Array of structs with their own dynamic content
        for (uint32_t i = 0; i < count; ++i) {
            uint8_t* elem = elemBase + i * f->elementSize;
            ParseStruct(elem, cursor, elemType, bufBase, bufSize);
        }
    } else if (f->auxTypeHash == HASH_STRING_B /* 434268429 */) {
        // Array of strings
        for (uint32_t i = 0; i < count; ++i) {
            char** sp = (char**)(elemBase + i * f->elementSize);
            if (*sp) {
                const char* s = (const char*)(*cursor);
                *sp = (char*)(*cursor);
                *cursor += strlen(s) + 1;
            }
        }
    }
    // Primitive arrays need no further fix-up
}
```

This is the core mechanism for things like:

- `array<struct>`,
- `array<string>`.

---

## 8. Asset Catalog – `catalog_131.bin`

`catalog_131.bin` is a central registry of all assets.  
It is loaded via:

- `sub_9CE0C0` → sets up globals then calls
- `sub_9CD7A0` → loads the catalog as an asset and walks its entries.

Within `sub_9CD7A0` we see a loop:

- `if (v7[1] > 0) { for (i = 0; i < v7[1]; ++i) sub_9CD6E0(base + 40*i); }`

So each catalog entry is 40 bytes (`0x28`), and `v7[1]` is the number of entries.

### 8.1. `CatalogEntry` structure

Reverse-engineered layout (40 bytes):

```c
struct Tag {
    char* tag;              // 0x00 (points into dynamic blob)
};

struct CatalogEntry {
    char*    assetNameWType;     // 0x00 e.g. "ZelemBoss.Phase"
    uint64_t compileTime;        // 0x08 build timestamp (e.g. 0x4EA9D222)
    uint32_t version;            // 0x10 layout version (most often 0)
    uint32_t typeCrc;            // 0x14 layout hash (= TypeDesc[666])
    uint32_t dataCrc;            // 0x18 CRC of the asset data (may be 0)
    char*    sourceFileNameWType;// 0x1C source asset name/path
    Tag*     tags;               // 0x20 pointer to array of tags
    uint32_t tagCount;           // 0x24 number of tags
};
```

A `Catalog` root struct (loaded via `sub_9CD5F0`) effectively contains:

```c
struct Catalog {
    CatalogEntry* entries;       // pointer to first entry
    uint32_t      entryCount;    // number of entries
    // additional fields may exist, but these are enough for loading
};
```

### 8.2. Role of `typeCrc`

The catalog `typeCrc` field stores the **layout hash** for the asset's type:

- This value matches `TypeDesc.layoutHash` (`TypeDesc[666]`),
- It is computed by `sub_9F43E0` at type registration time.

During asset loading, the engine:

1. Identifies the type (`Phase`, `Noun`, etc.) and obtains its `TypeDesc*`.
2. Compares the catalog's `typeCrc` with the `TypeDesc`'s `layoutHash`:
   - If they differ, the asset is considered incompatible with this executable.
   - If they match, the struct layout matches what the type expects.

From reverse-engineered data, the following mapping was recovered:

```text
2918576126 = Phase
1880021975 = AIDefinition
1548692568 = Noun
3537529058 = ServerEventDef
2679904315 = MarkerSet
869951664  = Level
2055095877 = CrystalTuning
2055095877 = EliteNPCGlobals
4149575164 = NPCAffix
2653367653 = MagicNumbers
4023341415 = DifficultyTuning
1937251865 = ChainLevels
323382020  = SectionConfig
3679623508 = DirectorTuning
1327041834 = NavPowerTuning
1529739036 = ObjectExtents
2284982096 = CharacterType
4042796009 = AffixTuning
2840452195 = CharacterAnimation
1723615329 = ClassAttributes
1080416045 = Condition
443971274  = LevelConfig
2051677239 = LevelObjectives
4079958693 = LootPreferences
120176969  = LootRigblock
1785749152 = LootPrefix
1593888494 = LootSuffix
4151284130 = NonPlayerClass
1051600125 = PlayerClass
3992167018 = PVPLevels
893687057  = SpaceshipTuning
1371579723 = TestAsset
225073938  = UnlocksTuning
1050168888 = WeaponTuning
```

Notes:

- `2055095877 = CrystalTuning` and `2055095877 = EliteNPCGlobals` share the **same layout hash**, which implies identical field layouts (they are effectively the same struct with different semantic roles).
- Duplicated rows (e.g. `ServerEventDef` listed twice) simply reflect repeated observations with consistent hashes.

For a parser, this table provides a way to go:

- `typeCrc` → type name → `TypeDesc`.

---

## 9. MagicNumbers

`MagicNumbers` appears both as a type (`AssetData::MagicNumbers`) and as a loaded table.

Its primary role is:

- to manage the mapping of “magic” hashes back to human-readable names:
  - type hashes,
  - field hashes,
  - enum values,
  - other hashed identifiers.

This is used for:

- tooling/debug (pretty-printing hashes),
- possibly internal scripting or diagnostics.

Importantly:

- The core asset loader (`sub_9CD2C0`) does **not** require `MagicNumbers` to parse the binary data.
- All the necessary decisions are made using:
  - `typeHash`,
  - `auxTypeHash`,
  - `TypeDesc`,
  - `FieldDesc`.

For external tools:

- `MagicNumbers` is optional for *parsing*, but very useful for presenting readable names for hashed IDs.

---

## 10. Example: `ZelemBoss.Phase`

Consider the following catalog entry (reverse-engineered):

```yaml
assetNameWType: ZelemBoss.Phase
compileTime: 0x4EA9D222
dataCrc: 0
typeCrc: 2918576126
sourceFileNameWType: ZelemBoss.Noun
version: 0
```

Using the `typeCrc` mapping:

- `2918576126 = Phase`

The loader thus:

1. Knows that `ZelemBoss.Phase` is of type `AssetData::Phase`,
2. Expects its layout to match the current `Phase` `TypeDesc`'s `layoutHash`,
3. To load it, calls:

   ```c
   base = sub_9CA760("ZelemBoss.Phase", &size);
   TypeDesc* t = LookupType(Hash("Phase"));
   cursor = base + t->dynamicOffset;
   sub_9CD2C0(base, &cursor, t, base, size);
   ```

Your parser can mirror this logic exactly, provided it has reconstructed the `Phase` `TypeDesc` and `FieldDesc` information.

---

## 11. How to Replicate the Loader in an External Parser

To faithfully reproduce Darkspore's asset loading logic:

1. **Reconstruct `TypeDesc` and `FieldDesc` data**  
   - From the executable (decompiled/RE), rebuild:
     - `TypeDesc` for each `AssetData::Xxx`:
       - `typeName`, `typeHash`, `fields`, `fieldCount`, `dynamicOffset`, `layoutHash`, `ops`.
     - `FieldDesc` arrays for each type:
       - `typeHash`, `fieldOffset`, `auxTypeHash`, `elementSize`, `countOffset`, etc.

2. **Implement the type registry**  
   - `LookupType(typeHash)` → `TypeDesc*`.
   - Optionally, also maintain a mapping from `typeCrc` (`layoutHash`) to `TypeDesc*` or type name.

3. **Implement `IsComplexType(TypeDesc*)`**  
   - Directly port logic from `sub_9C8660` + `sub_9C85A0`, or:
     - treat any type containing array fields or special dynamic field types as “complex”.

4. **Implement the fix-up function (`ParseStruct`)**  
   - Signature mirroring `sub_9CD2C0`:

     ```c++
     bool ParseStruct(uint8_t* structBase,
                      uint8_t*& cursor,
                      const TypeDesc* t,
                      uint8_t* bufBase,
                      size_t   bufSize);
     ```

   - For each `FieldDesc`:
     - If `LookupType(f.typeHash)` is non-null, treat it as an embedded struct and parse recursively.
     - Otherwise, switch on `f.typeHash` to handle:
       - `AssetRef`,
       - `StructBlobPtr`,
       - `String`,
       - `StringPair`,
       - `StringB`,
       - `Array`.

5. **Respect presence flags**  
   - Many fields use the pre-existing value in the fixed struct (`0` / non-zero) as the indicator that dynamic data should be read.
   - Arrays use `count` from the fixed struct to decide how much to read.

6. **Attach to catalog entries**  
   - For each `CatalogEntry`:
     - Use `typeCrc` to resolve the correct `TypeDesc`:
       - `typeCrc → typeName → TypeDesc`.
     - Optionally validate that `typeCrc` matches `TypeDesc.layoutHash`.
     - Read the asset file into memory.
     - Run `ParseStruct` starting at `structBase = base` and `cursor = base + TypeDesc.dynamicOffset`.

---

## 12. Summary

This document describes:

- The full **asset loading pipeline** in Darkspore,
- The internal `TypeDesc` / `FieldDesc` system,
- How layout hashes (`layoutHash` / `typeCrc`) are used for compatibility checking,
- The exact semantics of the “fix-up” phase implemented by `sub_9CD2C0`,
- The structure of the asset catalog (`catalog_131.bin`),
- The role (and non-critical nature) of `MagicNumbers` for parsing.

With this information, a third-party parser can:

- read the same asset binaries that the game consumes,
- reconstruct the in-memory `AssetData::Xxx` structures as the game sees them,
- and remain robust across assets as long as `typeCrc` matches the reconstructed `TypeDesc` layout hash for the given type.
