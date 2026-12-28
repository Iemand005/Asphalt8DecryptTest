$src = @'
using System;
using System.Runtime.InteropServices;
public class VaultStride {
  [DllImport("vaultcli.dll")] static extern int VaultOpenVault(ref Guid guid, uint flags, out IntPtr h);
  [DllImport("vaultcli.dll")] static extern int VaultCloseVault(ref IntPtr h);
  [DllImport("vaultcli.dll")] static extern int VaultEnumerateItems(IntPtr h, int flags, out int count, out IntPtr items);
  public static void Run() {
    Guid web = new Guid("4BF4C442-9B8A-41A0-B380-DD4A704DDB28");
    IntPtr h; VaultOpenVault(ref web, 0, out h);
    int count; IntPtr items; VaultEnumerateItems(h, 512, out count, out items);
    Console.WriteLine("count=" + count + " base=" + items.ToInt64().ToString("x"));
    foreach (int stride in new int[]{64,72,80,88,96,104,112}) {
      int ok=0; string first="";
      for (int i=0;i<count;i++) {
        IntPtr p = IntPtr.Add(items, i*stride);
        Guid g = (Guid)Marshal.PtrToStructure(p, typeof(Guid));
        if (g == new Guid("3CCD5499-87A8-4B10-A215-608888DD3B55") || g == new Guid("4BF4C442-9B8A-41A0-B380-DD4A704DDB28") || g == new Guid("2F1A6504-0641-44CF-8BB5-3612D865F2E5")) ok++;
        if (i==0) first=g.ToString();
      }
      Console.WriteLine("stride=" + stride + " valid_guids=" + ok + "/" + count + " first=" + first);
    }
    VaultCloseVault(ref h);
  }
}
'@
Add-Type -TypeDefinition $src
[VaultStride]::Run()
