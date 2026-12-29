using System;
using System.IO;
using System.Windows.Forms;

namespace Norain {
    internal static class ReconnectPreference {
        const string Name="desktop-reconnect";
        internal static bool? Read(string dir){
            string text;
            try{text=System.Text.Encoding.UTF8.GetString(File.ReadAllBytes(Path.Combine(dir,Name)));}
            catch(FileNotFoundException){return null;}
            if(text=="on")return true;
            if(text=="off")return false;
            throw new InvalidDataException("desktop-reconnect 内容无效，已保留原文件。");
        }
        // Publish a complete value. A concurrent first launch must not replace an existing choice.
        static void Write(string dir,string name,string value,bool replace){
            string path=Path.Combine(dir,name);
            string tmp=Path.Combine(dir,".norain-"+Guid.NewGuid().ToString("N"));
            try{
                File.WriteAllText(tmp,value);
                if(replace)File.Replace(tmp,path,null);
                else File.Move(tmp,path);
            }finally{if(File.Exists(tmp))File.Delete(tmp);}
        }
        internal static void Save(string dir,bool enabled){
            Write(dir,Name,enabled?"on":"off",Read(dir).HasValue);
        }
        internal static void Retry(string dir){
            const string name="desktop-retry";
            try{Write(dir,name,"once",false);}
            catch(IOException){if(!File.Exists(Path.Combine(dir,name)))throw;}
        }
    }
    sealed partial class Shell {
        Card startSettings,linkSettings,versionSettings;
        CheckBox retry;
        Button retryNow;
        Label retryStatus,coreStatus;
        void ShowCoreVersion(Reply view){
            var name=string.IsNullOrWhiteSpace(view.CoreVersion)?"版本未声明":view.CoreVersion;
            coreStatus.Text="桌面  "+Program.Version+"    ·    核心  "+name+"    ·    "+
                (view.DesktopAPI==0?"基础管理接口":"管理接口  "+view.DesktopAPI)+
                "\n"+(host.Attach?"正在管理独立节点。":"当前节点由桌面启动。")+"双击网络成员可查看对端版本及协商结果。";
        }
        void RefreshPreference(){
            try{
                var saved=ReconnectPreference.Read(host.Folder);
                retry.Checked=saved??host.Attach;
                retry.Enabled=retryNow.Enabled=true;
                retryStatus.Text=!saved.HasValue&&host.Attach?"已沿用命令行的自动重连策略。更改后将保存到此设备。":
                    retry.Checked?"已开启。连接失败后，后台会间隔一段时间再试。":"已关闭。启动时尝试一次，失败或掉线后可手动重试。";
            }catch(Exception ex){retry.Enabled=retryNow.Enabled=false;retryStatus.Text=ex.Message;}
        }
        void SettingsPage(){
            startSettings=Box(pages[3],0,0,850,142,"启动与后台");
            Txt(startSettings,host.Attach?"退出管理窗口后，独立启动的节点仍会运行。":"关闭窗口后留在托盘运行。要停止节点，请从托盘退出。",22,91,804,38,14,false,Muted);
            linkSettings=Box(pages[3],0,160,850,270,"组网连接");
            retry=Add(linkSettings,new CheckBox{Text="控制通道断开后自动重连",Enabled=false,AutoCheck=false,Cursor=Cursors.Hand,ForeColor=Ink},22,55,510,34);
            retryStatus=Txt(linkSettings,"正在读取设备设置…",22,94,804,44,14,false,Muted);
            retry.Click+=(s,e)=>{
                try{
                    ReconnectPreference.Save(host.Folder,!retry.Checked);
                    RefreshPreference();Note("已保存重连设置");
                }catch(Exception ex){Note(ex.Message,true);}
            };
            Txt(linkSettings,"仅重试有可用地址且未连接的成员，不切换代理出口。双击网络成员可查看失败原因和重试时间。",22,137,804,58,14,false,Muted);
            retryNow=Btn(linkSettings,"立即重试",22,206,230,()=>{
                try{
                    if(state==null||!File.Exists(Path.Combine(host.Folder,"network.nri"))){Note("请先加入网络",true);return;}
                    ReconnectPreference.Retry(host.Folder);
                    Note("已请求重试未连接的控制通道");
                }catch(Exception ex){Note(ex.Message,true);}
            },true);
            retryNow.Enabled=false;
            versionSettings=Box(pages[3],0,448,850,121,"");
            Txt(versionSettings,"版本与兼容性",22,14,540,32,18,true);
            checkRelease=Btn(versionSettings,"检查更新",644,12,184,()=>CheckForRelease(true));
            checkRelease.Enabled=false;
            coreStatus=Txt(versionSettings,"正在核对核心版本…",22,50,804,62,13,false,Muted);
        }
    }
}
