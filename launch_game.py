#!/usr/bin/env python3
import subprocess
import os
import sys

def launch_game():
    """Launch Asphalt 8 UWP game"""
    
    # Method 1: Using PowerShell with package name
    print("Method 1: PowerShell launch")
    try:
        # Get the package and launch it
        ps_cmd = (
            "Add-AppxPackage -Register ")
    except:
        pass
    
    # Method 2: Direct executable launch
    print("Method 2: Direct executable")
    exe_paths = [
        r"C:\Users\Lasse\AppData\Local\Packages\GAMELOFTSA.Asphalt8Airborne_0pp20fcewvvtj\LocalState\Asphalt8_w8.exe",
        r"C:\Windows\System32\explorer.exe shell:appsfolder",
    ]
    
    for exe in exe_paths:
        if os.path.exists(exe):
            print(f"Found: {exe}")
            try:
                proc = subprocess.Popen([exe], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                print(f"Started PID: {proc.pid}")
                import time
                time.sleep(2)
                if proc.poll() is None:
                    print("Game is running!")
                else:
                    stdout, stderr = proc.communicate(timeout=3)
                    print(f"Exited: {proc.returncode}")
                    print("stdout:", stdout[:100] if stdout else "None")
                    print("stderr:", stderr[:100] if stderr else "None")
            except Exception as e:
                print(f"Error: {e}")
            break
    
    # Method 3: Using the appx package name
    print("Method 3: PowerShell Start-Process")
    try:
        ps_cmd = (
            "Start-Process "
            "-FilePath \"C:\\Windows\\System32\\wbem\\wmic.exe\" "
            '-ArgumentList "product get name"'
        )
        result = subprocess.run(
            ['powershell', '-Command', ps_cmd],
            capture_output=True, text=True, timeout=10
        )
        print("PowerShell result:", result.returncode)
    except Exception as e:
        print("Error:", e)

if __name__ == "__main__":
    launch_game()