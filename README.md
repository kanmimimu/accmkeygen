# ACCMKeyGen

## Build
```
cargo build --release
```

## Usage
```
accmkeygen.exe                          Generate 1 key (6 groups)
accmkeygen.exe -n 10                    Generate 10 keys
accmkeygen.exe -groups 8                8 groups of 4 characters
accmkeygen.exe -steam 76561198...       Generate a Steam-bound "O4AK" key
accmkeygen.exe -seed 42                 Deterministic generation
accmkeygen.exe -verify KEY [-steam ID]  Verify a key locally
```
