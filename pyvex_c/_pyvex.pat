# nanobind stubgen patterns: types the generator cannot infer from the values.

^_pyvex\.enums$:
    enums: dict[str, dict[str, int]] = ...

^_pyvex\.guest_offsets$:
    guest_offsets: dict[tuple[str, str], int] = ...
