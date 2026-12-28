$src = @'
using System;
using System.Runtime.InteropServices;
public class VaultElemInfo {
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
  static bool Ok(IntPtr p) { long v = p.ToInt64(); return v > 0x100000000L && v < 0x7FFFFFFFFFFFL; }
  public static void Run() {
    Guid web = new Guid("4BF4C442-9B8A-41A0-B380-DD4A704DDB28");
    IntPtr h; VaultOpenVault(ref web, 0, out h);
    int count; IntPtr items; VaultEnumerateItems(h, 512, out count, out items);
    int sz = Marshal.SizeOf(typeof(VAULT_ITEM_WIN8));
    Console.WriteLine("count=" + count + " size=" + sz);
    for (int i = 0; i < count; i++) {
      VAULT_ITEM_WIN8 it = (VAULT_ITEM_WIN8)Marshal.PtrToStructure(IntPtr.Add(items, i*sz), typeof(VAULT_ITEM_WIN8));
      Console.Write("item#" + i + " res=" + it.pResourceElement.ToInt64().ToString("x") + " ident=" + it.pIdentityElement.ToInt64().ToString("x") + " friendly=" + it.pszCredentialFriendlyName.ToInt64().ToString("x") + " props=" + it.dwPropertiesCount);
      foreach (var p in new[]{ it.pResourceElement, it.pIdentityElement }) {
        if (!Ok(p)) { Console.Write(" [badElemPtr]"); continue; }
        int t0 = Marshal.ReadInt32(p), t8 = Marshal.ReadInt32(p, 8);
        IntPtr sp = Marshal.ReadIntPtr(p, 16);
        Console.Write(" (t0=" + t0 + " t8=" + t8 + " strPtr=" + (Ok(sp) ? sp.ToInt64().ToString("x") : "bad") + ")");
      }
      Console.WriteLine();
    }
    VaultCloseVault(ref h);
  }
}
'@
Add-Type -TypeDefinition $src
[VaultElemInfo]::Run()
