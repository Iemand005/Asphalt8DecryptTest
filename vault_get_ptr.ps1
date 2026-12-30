$src = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public class VaultPtr {
  [StructLayout(LayoutKind.Sequential)]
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
  [DllImport("vaultcli.dll")] static extern int VaultGetItem(IntPtr h, ref Guid schemaId, IntPtr pResource, IntPtr pIdentity, IntPtr pPackageSid, IntPtr hwnd, uint dwFlags, out IntPtr item);
  [DllImport("vaultcli.dll")] static extern int VaultFree(IntPtr p);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern bool ConvertSidToStringSid(IntPtr Sid, out IntPtr StringSid);

  static string Elem(IntPtr e) {
    if (e == IntPtr.Zero) return null;
    int type = Marshal.ReadInt32(e, 8);
    if (type != 7) return null;
    IntPtr sp = Marshal.ReadIntPtr(IntPtr.Add(e, 16));
    return sp == IntPtr.Zero ? null : Marshal.PtrToStringUni(sp);
  }

  public static string Run() {
    Guid[] vaults = new Guid[] {
      new Guid("4BF4C442-9B8A-41A0-B380-DD4A704DDB28"),
      new Guid("77BC582B-F0A6-4E15-4E80-61736B6F3B29")
    };
    var results = new List<string>();
    foreach (Guid vg0 in vaults) {
      Guid vg = vg0;
      IntPtr h;
      int hr = VaultOpenVault(ref vg, 0, out h);
      if (hr != 0) continue;
      int count; IntPtr items;
      hr = VaultEnumerateItems(h, 512, out count, out items);
      if (hr != 0) continue;
      int sz = Marshal.SizeOf(typeof(VAULT_ITEM_WIN8));
      for (int i = 0; i < count; i++) {
        IntPtr cur = IntPtr.Add(items, i * sz);
        VAULT_ITEM_WIN8 it = (VAULT_ITEM_WIN8)Marshal.PtrToStructure(cur, typeof(VAULT_ITEM_WIN8));
        string res = Elem(it.pResourceElement) ?? "";
        string idn = Elem(it.pIdentityElement) ?? "";
        IntPtr pwItem;
        int hr2 = VaultGetItem(h, ref it.SchemaId, it.pResourceElement, it.pIdentityElement, it.pPackageSid, IntPtr.Zero, 0, out pwItem);
        string cred = null;
        string sidStr = "";
        if (it.pPackageSid != IntPtr.Zero) {
          IntPtr ss;
          if (ConvertSidToStringSid(it.pPackageSid, out ss)) { sidStr = Marshal.PtrToStringUni(ss); }
        }
        if (hr2 == 0 && pwItem != IntPtr.Zero) {
          VAULT_ITEM_WIN8 pi = (VAULT_ITEM_WIN8)Marshal.PtrToStructure(pwItem, typeof(VAULT_ITEM_WIN8));
          cred = Elem(pi.pAuthenticatorElement);
          VaultFree(pwItem);
        }
        string credInfo = "hr2=" + hr2.ToString("x8") + " cred_len=" + (cred == null ? -1 : cred.Length);
        if (cred != null) {
          byte[] b64utf8 = System.Text.Encoding.UTF8.GetBytes(cred);
          bool isB64 = cred.Length % 4 == 0 && System.Text.RegularExpressions.Regex.IsMatch(cred, @"^[A-Za-z0-9+/=\r\n]+$");
          if (isB64) {
            try {
              byte[] dec = Convert.FromBase64String(cred);
              string hexp = BitConverter.ToString(dec, 0, Math.Min(24, dec.Length));
              string asciip = System.Text.Encoding.ASCII.GetString(dec, 0, Math.Min(60, dec.Length));
              credInfo += " B64_OK decoded_len=" + dec.Length + " hex_prefix=" + hexp + " ascii_prefix=" + asciip.Replace("\r"," ").Replace("\n"," ");
            } catch (Exception ex) { credInfo += " B64_FAIL " + ex.Message; }
          } else {
            credInfo += " RAW_prefix=" + cred.Substring(0, Math.Min(80, cred.Length));
          }
        }
        results.Add(string.Format("IDX={0} SID={1} SCHEMA={2}\n  RES={3}\n  ID={4}\n  {5}", i, sidStr, it.SchemaId, res, idn, credInfo));
        // Also store full cred to separate file lines for full local analysis
        results.Add("FULLCRED_HEX=" + (cred == null ? "" : BitConverter.ToString(System.Text.Encoding.UTF8.GetBytes(cred)).Replace("-", "")));
      }
      VaultCloseVault(ref h);
    }
    return string.Join("\n", results);
  }
}
'@
Add-Type -TypeDefinition $src
$out = [VaultPtr]::Run()
$out | Out-File -Encoding utf8 vault_ptr_all.txt
$out -split "`n" | Where-Object { $_ -notlike 'FULLCRED_HEX=*' }
