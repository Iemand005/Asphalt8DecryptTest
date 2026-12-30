import ctypes
import ctypes.wintypes as wt
import uuid
import hashlib
import struct

combase = ctypes.WinDLL("combase", use_last_error=True)

RoInitialize = combase.RoInitialize
RoInitialize.argtypes = [wt.DWORD]
RoInitialize.restype = ctypes.HRESULT

hr = RoInitialize(1)  # RO_INIT_MULTITHREADED
print("RoInitialize(MTA):", hex(hr & 0xFFFFFFFF))

WindowsCreateString = combase.WindowsCreateString
WindowsCreateString.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
WindowsCreateString.restype = ctypes.HRESULT

WindowsDeleteString = combase.WindowsDeleteString
WindowsDeleteString.argtypes = [ctypes.c_void_p]
WindowsDeleteString.restype = ctypes.HRESULT

RoGetActivationFactory = combase.RoGetActivationFactory
RoGetActivationFactory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
RoGetActivationFactory.restype = ctypes.HRESULT


def hstr(s):
    h = ctypes.c_void_p()
    hr = WindowsCreateString(s, len(s), ctypes.byref(h))
    assert hr == 0
    return h


class GUID(ctypes.Structure):
    _fields_ = [("data", ctypes.c_ubyte * 16)]


def make_guid(g):
    x = GUID()
    x.data[:] = uuid.UUID(g).bytes_le
    return x


def vtable_ptr(obj, index):
    vt = ctypes.cast(obj, ctypes.POINTER(ctypes.c_void_p))[0]
    return ctypes.cast(vt, ctypes.POINTER(ctypes.c_void_p))[index]


def get_factory(class_name, iid_str):
    hs = hstr(class_name)
    out = ctypes.c_void_p()
    g = make_guid(iid_str)
    hr = RoGetActivationFactory(hs, ctypes.byref(g), ctypes.byref(out))
    WindowsDeleteString(hs)
    if hr < 0:
        raise RuntimeError(f"factory failed {class_name}: {hr & 0xffffffff:#x}")
    return out


def call2(obj, idx, out_ptr):
    FN = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_void_p)
    return FN(vtable_ptr(obj, idx))(obj, out_ptr)


def call3(obj, idx, a2, out_ptr):
    FN = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
    return FN(vtable_ptr(obj, idx))(obj, a2, out_ptr)


def buffer_to_bytes(ibuf):
    ln = ctypes.c_uint32(0)
    hr = call2(ibuf, 6, ctypes.byref(ln))
    if hr < 0:
        raise RuntimeError(f"get_Length failed: {hr & 0xffffffff:#x}")
    access = ctypes.c_void_p()
    g = make_guid("905a0fef-bc53-11df-8c49-001e4fc686da")
    hr = call3(ibuf, 0, ctypes.byref(g), ctypes.byref(access))
    if hr < 0:
        raise RuntimeError(f"QI IBufferByteAccess failed: {hr & 0xffffffff:#x}")
    ptr = ctypes.c_void_p()
    FN_buf = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
    hr = FN_buf(vtable_ptr(access, 3))(access, ctypes.byref(ptr))
    if hr < 0:
        raise RuntimeError(f"Buffer failed: {hr & 0xffffffff:#x}")
    data = ctypes.string_at(ptr, ln.value)
    FN_rel = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)
    FN_rel(vtable_ptr(access, 2))(access)
    return data


def fmt_token(digest_hex):
    s = digest_hex[:16].lower()
    nums = []
    for i in range(0, 16, 4):
        val = struct.unpack(">I", s[i:i+4].encode("ascii"))[0]
        nums.append(str(val))
    return " ".join(nums)


target1 = "1647732324 1667576631 1664640313 825505893"
target2 = "845427558 875652148 828728372 1630746674"
print("Targets:")
print("  A:", target1)
print("  B:", target2)


def try_hash_source(label, get_buf):
    try:
        ibuf = get_buf()
        raw = buffer_to_bytes(ibuf)
        print(f"\n[{label}] raw len={len(raw)} hex={raw.hex()}")
        for alg in ("md5", "sha1", "sha256"):
            hx = getattr(hashlib, alg)(raw).hexdigest()
            t = fmt_token(hx)
            print(f"  {alg}: {hx} -> '{t}'  MATCH_A={t==target1} MATCH_B={t==target2}")
    except Exception as e:
        print(f"\n[{label}] error: {e}")


def get_pkg_token_id():
    f = get_factory("Windows.System.Profile.HardwareIdentification", "971260e0-f170-4a42-bd55-a900b212dae2")
    tok = ctypes.c_void_p()
    hr = call3(f, 6, None, ctypes.byref(tok))
    print("GetPackageSpecificToken(null) hr:", hex(hr & 0xFFFFFFFF))
    if hr < 0:
        raise RuntimeError(f"hr={hr & 0xffffffff:#x}")
    ib = ctypes.c_void_p()
    hr2 = call2(tok, 6, ctypes.byref(ib))
    print("  tok.get_Id hr:", hex(hr2 & 0xFFFFFFFF))
    return ib.value


def get_sys_id_pub():
    f = get_factory("Windows.System.Profile.SystemIdentification", "5581f42a-d3df-4d93-a37d-c41a616c6d01")
    info = ctypes.c_void_p()
    hr = call2(f, 6, ctypes.byref(info))
    print("SystemIdentification.GetSystemIdForPublisher hr:", hex(hr & 0xFFFFFFFF))
    if hr < 0:
        raise RuntimeError(f"hr={hr & 0xffffffff:#x}")
    ib = ctypes.c_void_p()
    hr2 = call2(info, 6, ctypes.byref(ib))
    print("  info.get_Id hr:", hex(hr2 & 0xFFFFFFFF))
    return ib.value


try_hash_source("GetPackageSpecificToken(null).Id (MTA)", get_pkg_token_id)
try_hash_source("SystemIdentification.GetSystemIdForPublisher().Id", get_sys_id_pub)
