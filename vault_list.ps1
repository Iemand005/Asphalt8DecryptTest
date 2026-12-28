$src = @'
using System;
using System.Runtime.InteropServices;
public class VaultList {
  [DllImport("vaultcli.dll")] public static extern int VaultEnumerateVaults(uint flags, out uint count, out IntPtr ppVaultGuids);
  [DllImport("vaultcli.dll", CharSet=CharSet.Unicode)] public static extern int VaultGetInformation(IntPtr hVault, out IntPtr ppName, out IntPtr ppGuid);
  [DllImport("vaultcli.dll", CharSet=CharSet.Unicode)] public static extern int VaultOpenVault(ref Guid guid, uint flags, out IntPtr phVault);
  [DllImport("vaultcli.dll")] public static extern int VaultCloseVault(ref IntPtr phVault);
  public static void Run() {
    uint count; IntPtr guids;
    int hr = VaultEnumerateVaults(0, out count, out guids);
    Console.WriteLine("vaults=" + count + " hr=0x" + hr.ToString("x8"));
    for (uint i=0;i<count;i++) {
      Guid g = (Guid)Marshal.PtrToStructure(IntPtr.Add(guids, (int)(i*16)), typeof(Guid));
      IntPtr h;
      hr = VaultOpenVault(ref g, 0, out h);
      if (hr == 0) {
        IntPtr name, gid;
        int hr2 = VaultGetInformation(h, out name, out gid);
        Console.WriteLine("  " + g + " name=" + (hr2==0 && name!=IntPtr.Zero ? Marshal.PtrToStringUni(name) : "?") + " hr=0x" + hr2.ToString("x8"));
        VaultCloseVault(ref h);
      } else Console.WriteLine("  " + g + " open hr=0x" + hr.ToString("x8"));
    }
    if (guids != IntPtr.Zero) Marshal.FreeHGlobal(guids);
  }
}
'@
Add-Type -TypeDefinition $src
[VaultList]::Run()
