import ctypes
import ctypes.wintypes as wt
import uuid
import hashlib
import struct

ole32 = ctypes.WinDLL("ole32", use_last_error=True)
combase = ctypes.WinDLL("combase", use_last_error=True)

RoInitialize = combase.RoInitialize
RoInitialize.argtypes = [wt.DWORD]
RoInitialize.restype = ctypes.HRESULT

hr = RoInitialize(0)  # RO_INIT_SINGLETHREADED
print("RoInitialize(STA):", hex(hr & 0xFFFFFFFF))

WindowsCreateString = combase.WindowsCreateString
WindowsCreateString.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
WindowsCreateString.restype = ctypes.HRESULT

WindowsDeleteString = combase.WindowsDeleteString
WindowsDeleteString.argtypes = [ctypes.c_void_p]
WindowsDeleteString.restype = ctypes.HRESULT

WindowsGetStringRawBuffer = combase.WindowsGetStringRawBuffer
WindowsGetStringRawBuffer.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
WindowsGetStringRawBuffer.restype = ctypes.c_void_p

RoGetActivationFactory = combase.RoGetActivationFactory
RoGetActivationFactory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
RoGetActivationFactory.restype = ctypes.HRESULT


def hstr(s):
    h = ctypes.c_void_p()
    hr = WindowsCreateString(s, len(s), ctypes.byref(h))
    assert hr == 0, hex(hr & 0xFFFFFFFF)
    return h


def guid_bytes(g):
    return uuid.UUID(g).bytes_le


class GUID(ctypes.Structure):
    _fields_ = [("data", ctypes.c_ubyte * 16)]


def make_guid(g):
    x = GUID()
    x.data[:] = guid_bytes(g)
    return x


def vtable_call(obj, index, restype, *argtypes_and_args):
    vt = ctypes.cast(obj, ctypes.POINTER(ctypes.c_void_p))[0]
    fn_addr = ctypes.cast(vt, ctypes.POINTER(ctypes.c_void_p))[index]
    proto = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *[a[0] for a in argtypes_and_args])
    fn = proto(fn_addr)
    return fn(obj, *[a[1] for a in argtypes_and_args])


def vtable_ptr(obj, index):
    vt = ctypes.cast(obj, ctypes.POINTER(ctypes.c_void_p))[0]
    return ctypes.cast(vt, ctypes.POINTER(ctypes.c_void_p))[index]


def get_factory(class_name, iid_str):
    hs = hstr(class_name)
    out = ctypes.c_void_p()
    g = make_guid(iid_str)
    hr = RoGetActivationFactory(hs, ctypes.byref(g), ctypes.byref(out))
    WindowsDeleteString(hs)
    print(f"RoGetActivationFactory({class_name}, {iid_str}): hr={hr & 0xFFFFFFFF:#x} ptr={out.value}")
    if hr < 0:
        raise RuntimeError(f"failed {hr:#x}")
    return out


def ibuffer_bytes(ibuf):
    # get_Length at slot 6 (0x18) on IBuffer (IInspectable child)
    length = ctypes.c_uint32(0)
    hr = vtable_call(ibuf, 6, ctypes.HRESULT, (ctypes.POINTER(ctypes.c_uint32), length.__class__ and ctypes.pointer(length)))
    # fix generic call signature:
    return None


def call3(obj, idx, a2, out_ptr):
    FN = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
    fn = FN(vtable_ptr(obj, idx))
    return fn(obj, a2, out_ptr)


def call2(obj, idx, out_ptr):
    FN = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_void_p)
    fn = FN(vtable_ptr(obj, idx))
    return fn(obj, out_ptr)


def hstring_val(hs):
    if not hs:
        return None
    ln = ctypes.c_uint32(0)
    p = WindowsGetStringRawBuffer(hs, ctypes.byref(ln))
    raw = ctypes.string_at(p, ln.value * 2)
    return raw.decode("utf-16le")


def buffer_to_bytes(ibuf):
    # IBuffer::get_Length -> vtable index 6
    ln = ctypes.c_uint32(0)
    FN1 = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32))
    hr = FN1(vtable_ptr(ibuf, 6))(ibuf, ctypes.byref(ln))
    if hr < 0:
        raise RuntimeError(f"get_Length hr={hr & 0xffffffff:#x}")
    # QI for IBufferByteAccess 905a0fef-bc53-11df-8c49-001e4fc686da
    access = ctypes.c_void_p()
    g = make_guid("905a0fef-bc53-11df-8c49-001e4fc686da")
    FN_qi = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
    # QI is index 0
    hr = FN_qi(vtable_ptr(ibuf, 0))(ibuf, ctypes.byref(g), ctypes.byref(access))
    if hr < 0:
        raise RuntimeError(f"QI IBufferByteAccess hr={hr & 0xffffffff:#x}")
    ptr = ctypes.c_void_p()
    # IBufferByteAccess : IUnknown -> Buffer at index 3
    FN_buf = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
    hr = FN_buf(vtable_ptr(access, 3))(access, ctypes.byref(ptr))
    if hr < 0:
        raise RuntimeError(f"Buffer hr={hr & 0xffffffff:#x}")
    data = ctypes.string_at(ptr, ln.value)
    FN_rel = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)
    FN_rel(vtable_ptr(access, 2))(access)
    return data


def fmt_token(digest_hex):
    s = digest_hex[:16].lower()
    nums = []
    for i in range(0, 16, 4):
        chunk = s[i:i+4]
        val = struct.unpack(">I", chunk.encode("ascii"))[0]
        nums.append(str(val))
    return " ".join(nums)


# 1. HashAlgorithmNames vtable+0x18
hn_factory = get_factory("Windows.Security.Cryptography.Core.HashAlgorithmNames", "6b5e0516-de96-4f0a-8d57-dcc9dae36c76")
hname_out = ctypes.c_void_p()
hr = call2(hn_factory, 6, ctypes.byref(hname_out))
hash_name = hstring_val(hname_out.value)
print("HashAlgorithmNames slot 6 string:", repr(hash_name))

# 2. GetPackageSpecificToken(NULL) -> HardwareToken -> get_Id()
hw_factory = get_factory("Windows.System.Profile.HardwareIdentification", "971260e0-f170-4a42-bd55-a900b212dae2")
tok = ctypes.c_void_p()
hr = call3(hw_factory, 6, None, ctypes.byref(tok))
print("GetPackageSpecificToken(null) hr:", hex(hr & 0xFFFFFFFF), "tok:", tok.value)

id_bytes = None
if hr >= 0 and tok.value:
    idbuf = ctypes.c_void_p()
    hr2 = call2(tok, 6, ctypes.byref(idbuf))
    print("HardwareToken.get_Id() hr:", hex(hr2 & 0xFFFFFFFF), "ibuf:", idbuf.value)
    if hr2 >= 0 and idbuf.value:
        id_bytes = buffer_to_bytes(idbuf.value)
        print("Id bytes len:", len(id_bytes), "hex:", id_bytes.hex())

# Also try SystemIdentification.GetSystemIdForPublisher() for comparison
try:
    si_factory = get_factory("Windows.System.Security.SystemIdentification", "d9d09d15-9f08-4f1b-9f6c-...") if False else None
except Exception as e:
    pass

target1 = "1647732324 1667576631 1664640313 825505893"
target2 = "845427558 875652148 828728372 1630746674"
print("Targets:", target1, "|", target2)

if id_bytes is not None:
    for alg in ("md5", "sha1", "sha256"):
        hx = getattr(hashlib, alg)(id_bytes).hexdigest()
        t = fmt_token(hx)
        print(f"{alg} of Token.Id -> {hx[:32]} -> '{t}'  MATCH2={t == target2} MATCH1={t == target1}")

# Also test hash via WinRT HashAlgorithmProvider.OpenAlgorithm(hash_name) on Token.Id
hp_factory = get_factory("Windows.Security.Cryptography.Core.HashAlgorithmProvider", "9fac9741-5cc4-4336-ae38-6212b75a915a")
provider = ctypes.c_void_p()
hr = call3(hp_factory, 6, hname_out.value, ctypes.byref(provider))
print("HashAlgorithmProvider.OpenAlgorithm(hr):", hex(hr & 0xFFFFFFFF), "provider:", provider.value)
if hr >= 0 and provider.value and idbuf.value:
    # IHashAlgorithmProvider vtable: let's check slots 6..10; HashData(IBuffer, IBuffer**)? Try slot 6,7,8
    for slot in range(6, 10):
        outb = ctypes.c_void_p()
        try:
            hr3 = call3(provider, slot, idbuf.value, ctypes.byref(outb))
            print(f"  provider slot {slot} call3 hr={hr3 & 0xffffffff:#x} out={outb.value}")
            if hr3 >= 0 and outb.value:
                ob = buffer_to_bytes(outb.value)
                print("    bytes:", len(ob), ob.hex())
                if len(ob) >= 16:
                    print("    as first16 hex token:", fmt_token(ob.hex()))
        except Exception as e:
            print(f"  slot {slot} err {e}")
