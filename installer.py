"""Windows Shell Integration Installer - Thêm menu click phải cho file DOCX."""

import os
import sys
import winreg
import ctypes
from pathlib import Path

# Fix UTF-8 output on Windows
if sys.platform == 'win32':
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')


SCRIPT_DIR = Path(__file__).parent.resolve()


def is_admin():
    """Kiểm tra có quyền admin không."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False


def request_admin():
    """Yêu cầu quyền admin và thoát."""
    print("\n! Can quyen Administrator de thuc hien!")
    print("   Dang yeu cau UAC...")
    try:
        ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, f'"{sys.argv[0]}" {" ".join(sys.argv[1:])}', None, 1
        )
    except Exception as e:
        print(f"Loi: {e}")
    os._exit(0)


def run_as_admin():
    """Chạy lại với quyền admin."""
    if not is_admin():
        ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, f'"{sys.argv[0]}" --install', None, 1
        )
        sys.exit(0)


def get_python_path():
    """Lấy đường dẫn Python hiện tại."""
    return sys.executable


def register_shell_integration():
    """Đăng ký shell integration vào Windows Registry."""
    python_exe = get_python_path()
    main_py = SCRIPT_DIR / "main.py"
    
    # Windows 11: Đăng ký vào cả 2 vị trí
    # 1. Cho menu mở rộng (Show more options)
    file_extensions = ['.docx', '.docm']
    
    for ext in file_extensions:
        key_path = f"Software\\Classes\\SystemFileAssociations\\{ext}\\shell\\ATHDH"
        command_path = f"{key_path}\\command"
        
        try:
            key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path)
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "ATHDH - Phân tích & Giải nén")
            winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, f'"{python_exe}",0')
            winreg.CloseKey(key)
            
            key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, command_path)
            cmd = f'"{python_exe}" "{main_py}" --analyze "%1"'
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, cmd)
            winreg.CloseKey(key)
            
            print(f"✅ Đã đăng ký cho {ext} (menu mở rộng)")
            
        except Exception as e:
            print(f"❌ Lỗi đăng ký {ext}: {e}")
    
    # 2. Cho menu trực tiếp (Windows 11 không cần Show more options)
    # Đăng ký vào *\shell để hiện cho mọi file
    try:
        key_path = "Software\\Classes\\*\\shell\\ATHDH"
        command_path = key_path + "\\command"
        
        key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path)
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "ATHDH - Phân tích DOCX")
        winreg.SetValueEx(key, "AppliesTo", 0, winreg.REG_SZ, ".docx OR .docm")
        winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, f'"{python_exe}",0')
        winreg.CloseKey(key)
        
        key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, command_path)
        cmd = f'"{python_exe}" "{main_py}" --analyze "%1"'
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, cmd)
        winreg.CloseKey(key)
        
        print("✅ Đã đăng ký menu trực tiếp (Windows 11)")
        
    except Exception as e:
        print(f"⚠️ Không đăng ký được menu trực tiếp: {e}")
            
    create_desktop_shortcut()
    create_start_menu_shortcut()
    
    print("\n🎉 Cài đặt hoàn tất!")
    print("Bây giờ bạn có thể click phải vào file .docx/.docm để sử dụng ATHDH!")


def delete_key_recursive(hkey, path):
    """Xóa key và tất cả subkeys (dùng winreg để đệ quy)."""
    try:
        key = winreg.OpenKey(hkey, path, 0, winreg.KEY_ALL_ACCESS)
    except FileNotFoundError:
        return  # Key không tồn tại, bỏ qua
    except Exception as e:
        print(f"❌ Không mở được key '{path}': {e}")
        return

    # Xóa tất cả subkeys trước (luôn xóa index 0 vì list thay đổi sau mỗi lần xóa)
    while True:
        try:
            subkey_name = winreg.EnumKey(key, 0)
            winreg.CloseKey(key)
            delete_key_recursive(hkey, f"{path}\\{subkey_name}")
            key = winreg.OpenKey(hkey, path, 0, winreg.KEY_ALL_ACCESS)
        except OSError:
            break  # Không còn subkey nào

    winreg.CloseKey(key)

    try:
        winreg.DeleteKey(hkey, path)
    except Exception as e:
        print(f"❌ Không xóa được key '{path}': {e}")


def unregister_shell_integration():
    """Gỡ bỏ shell integration."""
    print("🔄 Đang gỡ shell integration...")
    
    # Danh sách các key cần xóa (bao gồm cả subkey command)
    keys_to_delete = [
        "Software\\Classes\\SystemFileAssociations\\.docx\\shell\\ATHDH",
        "Software\\Classes\\SystemFileAssociations\\.docm\\shell\\ATHDH",
        "Software\\Classes\\*\\shell\\ATHDH",
    ]
    
    for key_path in keys_to_delete:
        # Kiểm tra key có tồn tại không
        try:
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path)
            winreg.CloseKey(k)
        except FileNotFoundError:
            print(f"⚠️ Key không tồn tại: {key_path}")
            continue
        except Exception:
            pass

        # Dùng delete_key_recursive để xóa cả cây key
        delete_key_recursive(winreg.HKEY_CURRENT_USER, key_path)
        
        # Xác nhận đã xóa thành công
        try:
            winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path)
            print(f"❌ Vẫn còn key (xóa thất bại): {key_path}")
        except FileNotFoundError:
            print(f"✅ Đã gỡ: {key_path}")
    
    # Xóa shortcut (chỉ gọi 1 lần)
    remove_desktop_shortcut()
    remove_start_menu_shortcut()
    
    print("\n🗑️ Đã gỡ cài đặt ATHDH khỏi hệ thống!")


def create_desktop_shortcut():
    """Tạo shortcut trên Desktop bằng PowerShell."""
    try:
        desktop = Path(os.path.join(os.environ['USERPROFILE'], 'Desktop'))
        shortcut_path = desktop / "ATHDH - DOCX Analyzer.lnk"
        
        python_exe = get_python_path()
        main_py = SCRIPT_DIR / "main.py"
        
        import subprocess
        
        ps_script = f'''
$WshShell = New-Object -ComObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut("{shortcut_path}")
$Shortcut.TargetPath = "{python_exe}"
$Shortcut.Arguments = "--gui"
$Shortcut.WorkingDirectory = "{SCRIPT_DIR}"
$Shortcut.Description = "ATHDH - DOCX Malware Analyzer"
$Shortcut.Save()
'''
        
        subprocess.run(['powershell', '-Command', ps_script], capture_output=True)
        print(f"✅ Đã tạo shortcut trên Desktop")
        
    except Exception as e:
        print(f"⚠️ Không tạo được shortcut Desktop: {e}")


def create_start_menu_shortcut():
    """Tạo shortcut trong Start Menu bằng PowerShell."""
    try:
        start_menu = Path(os.path.join(os.environ['APPDATA'], 'Microsoft', 'Windows', 'Start Menu', 'Programs'))
        shortcut_path = start_menu / "ATHDH - DOCX Analyzer.lnk"
        
        python_exe = get_python_path()
        main_py = SCRIPT_DIR / "main.py"
        
        import subprocess
        
        ps_script = f'''
$WshShell = New-Object -ComObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut("{shortcut_path}")
$Shortcut.TargetPath = "{python_exe}"
$Shortcut.Arguments = "--gui"
$Shortcut.WorkingDirectory = "{SCRIPT_DIR}"
$Shortcut.Description = "ATHDH - DOCX Malware Analyzer"
$Shortcut.Save()
'''
        
        subprocess.run(['powershell', '-Command', ps_script], capture_output=True)
        print(f"✅ Đã tạo shortcut trong Start Menu")
        
    except Exception as e:
        print(f"⚠️ Không tạo được shortcut Start Menu: {e}")


def remove_desktop_shortcut():
    """Xóa shortcut Desktop."""
    try:
        desktop = Path(os.path.join(os.environ['USERPROFILE'], 'Desktop'))
        shortcut_path = desktop / "ATHDH - DOCX Analyzer.lnk"
        if shortcut_path.exists():
            shortcut_path.unlink()
            print(f"✅ Đã xóa shortcut Desktop")
    except Exception as e:
        pass


def remove_start_menu_shortcut():
    """Xóa shortcut Start Menu."""
    try:
        start_menu = Path(os.path.join(os.environ['APPDATA'], 'Microsoft', 'Windows', 'Start Menu', 'Programs'))
        shortcut_path = start_menu / "ATHDH - DOCX Analyzer.lnk"
        if shortcut_path.exists():
            shortcut_path.unlink()
            print(f"✅ Đã xóa shortcut Start Menu")
    except Exception as e:
        pass


def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--install':
        if not is_admin():
            request_admin()
            return
        register_shell_integration()
        input("\nNhan Enter de thoat...")
        
    elif len(sys.argv) > 1 and sys.argv[1] == '--uninstall':
        if not is_admin():
            request_admin()
            return
        unregister_shell_integration()
        input("\nNhan Enter de thoat...")
        
    else:
        print("=" * 50)
        print("ATHDH - Windows Shell Integration Installer")
        print("=" * 50)
        print()
        print("Cách sử dụng:")
        print("  python installer.py --install    # Cài đặt")
        print("  python installer.py --uninstall # Gỡ cài đặt")
        print()
        print("Sau khi cài đặt:")
        print("  • Click phải vào file .docx/.docm sẽ thấy menu 'ATHDH'")
        print("  • Có shortcut trên Desktop và Start Menu")
        print()
        
        if not is_admin():
            print("⚠️  Khuyến nghị chạy với quyền Admin:")
            print("    Right-click cmd.exe → Run as administrator")
            print(f"    cd {SCRIPT_DIR}")
            print("    python installer.py --install")
            print()
            choice = input("Tiếp tục cài đặt (không có admin)? (y/n): ").strip().lower()
            if choice == 'y':
                register_shell_integration()
        else:
            choice = input("Cài đặt ngay? (y/n): ").strip().lower()
            if choice == 'y':
                register_shell_integration()
        
        input("\nNhấn Enter để thoát...")


if __name__ == "__main__":
    main()