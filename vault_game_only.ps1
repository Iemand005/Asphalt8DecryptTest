# Read ONLY game-related Web Credentials entries; print no unrelated names or values.
$src = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public class GameVault {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Ansi)]
  public struct VAULT_ITEM_WIN8 {
    public Guid SchemaId;
    public IntPtr pszCredentialFriendlyName;
    public IntPtr pResourceElement;
    public IntPtr pIdentityElement;
    public IntPtr pAuthenticatorElement;
    public IntPtr pPackageSid;
    public UInt64 LastModified;
    public UInt32 dwFlags;
    public UInt32 dwPropertiesCount;
    public IntPtr pPropertyElements;
  }
  [DllImport("vaultcli.dll")] static extern int VaultOpenVault(ref Guid guid, uint flags, out IntPtr h);
  [DllImport("vaultcli.dll")] static extern int VaultCloseVault(ref IntPtr h);
  [DllImport("vaultcli.dll")] static extern int VaultEnumerateItems(IntPtr h, int flags, out int count, out IntPtr items);
  [DllImport("vaultcli.dll")] static extern int VaultGetItem(IntPtr h, ref Guid schemaId, IntPtr pResource, IntPtr pIdentity, IntPtr pPackageSid, IntPtr zero, int arg6, out IntPtr item);
  [DllImport("vaultcli.dll")] static extern int VaultFree(ref IntPtr p);
  static int ElemType(IntPtr e) { return e == IntPtr.Zero ? -1 : Marshal.ReadInt32(e); }
  static string Elem(IntPtr e) {
    if (e == IntPtr.Zero) return null;
    int type = Marshal.ReadInt32(e);
    if (type != 7) return null;
    IntPtr sp = Marshal.ReadIntPtr(IntPtr.Add(e, 16));
    return sp == IntPtr.Zero ? null : Marshal.PtrToStringUni(sp);
  }
  public static void Run() {
    Guid web = new Guid("4BF4C442-9B8A-41A0-B380-DD4A704DDB28");
    IntPtr h;
    int hr = VaultOpenVault(ref web, 0, out h);
    if (hr != 0) { Console.WriteLine("open web vault hr=0x" + hr.ToString("x8")); return; }
    int count; IntPtr items;
    hr = VaultEnumerateItems(h, 512, out count, out items);
    Console.WriteLine("web vault item count=" + count + " hr=0x" + hr.ToString("x8"));
    if (hr == 0 && count > 0) {
      int sz = Marshal.SizeOf(typeof(VAULT_ITEM_WIN8));
      for (int i = 0; i < count; i++) {
        IntPtr cur = IntPtr.Add(items, i * sz);
        VAULT_ITEM_WIN8 it = (VAULT_ITEM_WIN8)Marshal.PtrToStructure(cur, typeof(VAULT_ITEM_WIN8));
        if (i == 0) {
          foreach (var kv in new[] { new { n="res", p=it.pResourceElement }, new { n="ident", p=it.pIdentityElement }, new { n="pkg", p=it.pPackageSid } }) {
            if (kv.p != IntPtr.Zero) {
              Console.Write("elem " + kv.n + ":");
              for (int q = 0; q < 24; q += 4) Console.Write(" " + Marshal.ReadInt32(kv.p, q).ToString("x8"));
              Console.WriteLine();
            }
          }
          Console.WriteLine("friendly_ptr=" + it.pszCredentialFriendlyName + " props=" + it.dwPropertiesCount + " flags=" + it.dwFlags);
        }
        string res = Elem(it.pResourceElement) ?? "";
        string idn = Elem(it.pIdentityElement) ?? "";
        string both = (res + " " + idn).ToLowerInvariant();
        bool match = both.Contains("_gaia_anon_gluid") || both.Contains("asphalt") || both.Contains("gameloft") || both.Contains("gluid") || both.Contains("gaia") || both.Contains("0pp20fcewvvtj");
        if (!match) continue;
        IntPtr pwItem;
        int hr2 = VaultGetItem(h, ref it.SchemaId, it.pResourceElement, it.pIdentityElement, it.pPackageSid, IntPtr.Zero, 0, out pwItem);
        string cred = null;
        if (hr2 == 0 && pwItem != IntPtr.Zero) {
          VAULT_ITEM_WIN8 pi = (VAULT_ITEM_WIN8)Marshal.PtrToStructure(pwItem, typeof(VAULT_ITEM_WIN8));
          cred = Elem(pi.pAuthenticatorElement);
          VaultFree(ref pwItem);
        }
        Console.WriteLine("MATCH resource=" + res + " identity=" + idn + " get_hr=0x" + hr2.ToString("x8") + " cred_present=" + (cred != null));
        if (cred != null) {
          byte[] raw = System.Text.Encoding.UTF8.GetBytes(cred);
          Console.WriteLine("  cred_base64=" + Convert.ToBase64String(raw) + " utf8_len=" + raw.Length);
          try {
            byte[] dec = Convert.FromBase64String(cred);
            Console.WriteLine("  decoded_base64_len=" + dec.Length + " hex_prefix=" + BitConverter.ToString(dec, 0, Math.Min(16, dec.Length)));
          } catch {
            Console.WriteLine("  not_base64");
          }
        }
      }
    }
    VaultCloseVault(ref h);
  }
}
'@
Add-Type -TypeDefinition $src
[GameVault]::Run()
