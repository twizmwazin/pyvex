from typing import Protocol, TypedDict, runtime_checkable


class Register(Protocol):
    """
    A register. Pyvex should probably not have this dependency.
    """

    name: str


class Arch(Protocol):
    """
    An architecture description.
    """

    name: str
    ip_offset: int
    bits: int
    instruction_endness: str
    memory_endness: str
    byte_width: int
    register_list: list[Register]
    registers: dict[str, tuple[int, int]]

    def translate_register_name(self, offset: int, size: int | None = None) -> str | None: ...

    def get_register_offset(self, name: str) -> int: ...


class VexHwCacheInfo(TypedDict, total=False):
    """
    The cache description inside a VexArchInfo. The caches themselves cannot be described from Python.
    """

    num_levels: int
    num_caches: int
    caches: None
    icaches_maintain_coherence: bool


class VexArchInfo(TypedDict, total=False):
    """
    The fields of libVEX's VexArchInfo that can be set for a lift. A field that is left out is zero.
    """

    hwcaps: int
    endness: int
    ppc_icache_line_szB: int
    ppc_dcbz_szB: int
    ppc_scv_supported: bool
    ppc_dcbzl_szB: int
    arm64_dMinLine_lg2_szB: int
    arm64_iMinLine_lg2_szB: int
    arm64_cache_block_size: int
    arm64_requires_fallback_LLSC: bool
    hwcache_info: VexHwCacheInfo
    x86_cr0: int


@runtime_checkable
class LibvexArch(Protocol):
    """
    The description for an architecture that is usable with libvex
    """

    vex_arch: str
    vex_archinfo: VexArchInfo
