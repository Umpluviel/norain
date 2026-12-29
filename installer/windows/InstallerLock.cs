using System;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

sealed partial class Setup {
    // Delete-on-close handles do not run close processing after a VM loses
    // power. Persist owner evidence on the file itself before publishing it.
    // An existing file is opened without truncation or delete-on-close. The
    // only handle that can retire it is the exclusive handle that verified it.
    [StructLayout(LayoutKind.Sequential)]
    struct LockInfo {
        public uint Attributes,CreatedLow,CreatedHigh,AccessLow,AccessHigh,WriteLow,WriteHigh;
        public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
    }
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct RenameInfo {
        public uint Replace;
        public IntPtr Root;
        public uint Bytes;
        public char Name;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint mode,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle file,out LockInfo info);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle file,int kind,byte[] value,int bytes);

    static FileStream OpenLock(string path,bool create){
        const uint ReadWriteDelete=0xC0010000,OpenReparsePoint=0x00200000,WriteThrough=0x80000000;
        const uint CreateNew=1,OpenExisting=3;
        var h=CreateFile(path,ReadWriteDelete,0,IntPtr.Zero,create?CreateNew:OpenExisting,OpenReparsePoint|WriteThrough,IntPtr.Zero);
        if(h.IsInvalid){
            var error=new Win32Exception(Marshal.GetLastWin32Error());
            h.Dispose();throw error;
        }
        try{return new FileStream(h,FileAccess.ReadWrite);}
        catch{h.Dispose();throw;}
    }
    static byte[] OwnerProof(FileStream file,string path,string scope){
        LockInfo id;
        if(!GetFileInformationByHandle(file.SafeFileHandle,out id))throw new Win32Exception(Marshal.GetLastWin32Error());
        if((id.Attributes&(uint)(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0||id.Links!=1||
           (id.IndexHigh==0&&id.IndexLow==0))throw new IOException("锁文件类型或身份异常。");
        return Utf8.GetBytes("Norain.Windows.Lock.1\n"+Path.GetFullPath(path).ToUpperInvariant()+"\n"+
            Path.GetFullPath(scope).ToUpperInvariant()+"\n"+id.Volume.ToString("X8")+
            id.IndexHigh.ToString("X8")+id.IndexLow.ToString("X8")+id.CreatedHigh.ToString("X8")+id.CreatedLow.ToString("X8"));
    }
    static void DeleteWhenClosed(FileStream f){
        const int FileDispositionInfo=4;
        byte[] yes=BitConverter.GetBytes(1);
        if(!SetFileInformationByHandle(f.SafeFileHandle,FileDispositionInfo,yes,yes.Length))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }
    internal static FileStream PublishLock(string path,string scope){
        string tmp=Path.Combine(Path.GetDirectoryName(path),".norain-lock-"+Guid.NewGuid().ToString("N")+".tmp");
        var file=OpenLock(tmp,true);
        try{
            var proof=ProtectedData.Protect(OwnerProof(file,path,scope),null,DataProtectionScope.CurrentUser);
            file.Write(proof,0,proof.Length);
            file.Flush(true);
            // Rename this handle in the same directory, without replacement.
            // In particular, a writer racing us can never be overwritten.
            const int FileRenameInfo=3;
            var name=Encoding.Unicode.GetBytes(Path.GetFullPath(path));
            byte[] rename=new byte[Marshal.SizeOf(typeof(RenameInfo))+name.Length];
            BitConverter.GetBytes(name.Length).CopyTo(rename,(int)Marshal.OffsetOf(typeof(RenameInfo),"Bytes"));
            name.CopyTo(rename,(int)Marshal.OffsetOf(typeof(RenameInfo),"Name"));
            if(!SetFileInformationByHandle(file.SafeFileHandle,FileRenameInfo,rename,rename.Length))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            file.Flush(true);
            return file;
        }catch{
            try{DeleteWhenClosed(file);}finally{file.Dispose();}
            throw;
        }
    }
    internal static FileStream OwnFile(string path,string scope){
        FileStream file=null;
        try{
            if(File.Exists(path)){
                file=OpenLock(path,false);
                if(file.Length<1||file.Length>8192)throw new IOException("未知锁文件。");
                var expected=OwnerProof(file,path,scope);
                var proof=new BinaryReader(file).ReadBytes((int)file.Length);
                var actual=ProtectedData.Unprotect(proof,null,DataProtectionScope.CurrentUser);
                if(!expected.SequenceEqual(actual))throw new IOException("锁文件不属于该目录或事务。");
            }else file=PublishLock(path,scope);
            DeleteWhenClosed(file);
            return file;
        }catch(Exception ex){
            if(file!=null)file.Dispose();
            throw new IOException("无法独占 "+path+"，请等待其他安装或配置写入完成。无法确认归属的锁将保留。",ex);
        }
    }
}
