using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;

sealed partial class Setup {
    // WScript.Shell may reject an otherwise valid TargetPath if it contains
    // characters outside the system ANSI code page. Use the wide shell API for
    // both the link file and its target. Never resolve or run a foreign link.
    [ComImport,Guid("00021401-0000-0000-C000-000000000046")]
    class ShellLink {}
    [ComImport,Guid("000214F9-0000-0000-C000-000000000046"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellLinkW {
        void GetPath([Out,MarshalAs(UnmanagedType.LPWStr)] StringBuilder path,int count,IntPtr findData,uint flags);
        void GetIDList(out IntPtr id);
        void SetIDList(IntPtr id);
        void GetDescription([Out,MarshalAs(UnmanagedType.LPWStr)] StringBuilder text,int count);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string text);
        void GetWorkingDirectory([Out,MarshalAs(UnmanagedType.LPWStr)] StringBuilder path,int count);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string path);
        void GetArguments([Out,MarshalAs(UnmanagedType.LPWStr)] StringBuilder args,int count);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string args);
        void GetHotkey(out ushort key);
        void SetHotkey(ushort key);
        void GetShowCmd(out int show);
        void SetShowCmd(int show);
        void GetIconLocation([Out,MarshalAs(UnmanagedType.LPWStr)] StringBuilder icon,int count,out int index);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string icon,int index);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string path,uint reserved);
        void Resolve(IntPtr owner,uint flags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string path);
    }
    internal static bool ShortcutMatches(string file,string dir,bool complete){
        Plain(file);
        var obj=new ShellLink();
        try{
            ((IPersistFile)obj).Load(file,0);
            var link=(IShellLinkW)obj;
            const uint RawPath=4;
            var buf=new StringBuilder(32768);
            link.GetPath(buf,buf.Capacity,IntPtr.Zero,RawPath);
            string target=Path.Combine(dir,DesktopExe);
            if(!Same(buf.ToString(),target))return false;
            if(!complete)return true;
            buf.Clear();link.GetWorkingDirectory(buf,buf.Capacity);
            if(!Same(buf.ToString(),dir))return false;
            buf.Clear();link.GetArguments(buf,buf.Capacity);
            if(buf.Length!=0)return false;
            int index;
            buf.Clear();link.GetIconLocation(buf,buf.Capacity,out index);
            return index==0&&Same(buf.ToString(),target);
        }finally{Marshal.FinalReleaseComObject(obj);}
    }
    internal static void WriteShortcut(string draft,string dir){
        var obj=new ShellLink();
        try{
            var link=(IShellLinkW)obj;
            string exe=Path.Combine(dir,DesktopExe);
            link.SetPath(exe);
            link.SetWorkingDirectory(dir);
            link.SetIconLocation(exe,0);
            ((IPersistFile)obj).Save(draft,true);
        }finally{Marshal.FinalReleaseComObject(obj);}
        if(!ShortcutMatches(draft,dir,true))throw new IOException("无法核对快捷方式目标与工作目录。");
    }
}
