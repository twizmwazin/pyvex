from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from .enums import IREndness, VexArch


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
    instruction_endness: "IREndness | str"
    memory_endness: "IREndness | str"
    byte_width: int
    register_list: list[Register]
    registers: dict[str, tuple[int, int]]

    def translate_register_name(self, offset: int, size: int | None = None) -> str | None: ...

    def get_register_offset(self, name: str) -> int: ...


@runtime_checkable
class LibvexArch(Protocol):
    """
    The description for an architecture that is usable with libvex
    """

    vex_arch: "VexArch | str"
    vex_archinfo: dict[str, Any]
