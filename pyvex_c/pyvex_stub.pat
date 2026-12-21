# Types that nanobind's stub generator cannot work out for itself.

enums:
    enums: dict[str, dict[str, int]]

guest_offsets:
    guest_offsets: dict[tuple[str, str], int]

# Pointers that VEX leaves NULL, which come out as None.

IRCAS.expdHi:
    @property
    def expdHi(self) -> IRExpr | None: ...

IRCAS.dataHi:
    @property
    def dataHi(self) -> IRExpr | None: ...

IRStmt_Ist_LLSC.storedata:
    @property
    def storedata(self) -> IRExpr | None: ...

IRDirty.mAddr:
    @property
    def mAddr(self) -> IRExpr | None: ...
