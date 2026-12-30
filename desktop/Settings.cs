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
        internal static void Write(string dir,string name,string value,bool replace){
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
        CheckBox retry,proxyStartup,providerStartup;
        Button resumeProvider;
        void UpdateStartup(){
            bool ok=state!=null&&state.StartupSupported;
            bool legacy=ok&&state.LegacyProxy;
            proxyStartup.CheckState=legacy?CheckState.Indeterminate:ok&&state.AutoProxy?CheckState.Checked:CheckState.Unchecked;
            proxyStartup.Text=legacy?"旧策略随系统网卡启动，出口离线时阻止代理流量。点击关闭":"启动时如果代理可用则启动代理";
            proxyStartup.Enabled=ok&&state.HasProxyPolicy&&!busy;
            providerStartup.Checked=ok&&state.AutoProvider;
            providerStartup.Enabled=ok&&state.RegisteredProvider&&!busy;
            resumeProvider.Enabled=ok&&state.RegisteredProvider&&state.Port==0&&!busy;
        }
        Button retryNow;
        Label retryStatus,coreStatus;
        void ShowCoreVersion(Reply view){
            authorityCoreVersion=view.CoreVersion;
            var name=string.IsNullOrWhiteSpace(view.CoreVersion)?"版本未声明":view.CoreVersion;
            coreStatus.Text="桌面  "+Program.Version+"    ·    核心  "+name+"    ·    "+
                (view.DesktopAPI==0?"基础管理接口":"管理接口  "+view.DesktopAPI)+
                "\n"+(host.Attach?"正在管理独立节点。":host.Resumed?"已接回静默节点。":"当前节点由桌面启动。")+"双击网络成员可查看对端版本及协商结果。";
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
            startSettings=Box(pages[3],0,0,850,324,"启动与后台");
            proxyStartup=Add(startSettings,new CheckBox{Text="启动时如果代理可用则启动代理",AutoCheck=false,Enabled=false,Cursor=Cursors.Hand,ForeColor=Ink},22,90,797,32);
            providerStartup=Add(startSettings,new CheckBox{Text="启动时自动配置本机出口",AutoCheck=false,Enabled=false,Cursor=Cursors.Hand,ForeColor=Ink},22,128,520,32);
            resumeProvider=Btn(startSettings,"恢复本机出口",585,126,236,()=>Act(new{Action="resume-provider"}));
            resumeProvider.Enabled=false;
            proxyStartup.Click+=(s,e)=>Act(new{Action="startup-proxy",Name=proxyStartup.Checked?"off":"on"},r=>Note(r.Message));
            providerStartup.Click+=(s,e)=>Act(new{Action="startup-provider",Name=providerStartup.Checked?"off":"on"},r=>Note("已保存，下次启动生效。当前共享保持不变。"));
            Txt(startSettings,"先使用一次代理保存策略，启动时验证出口后请求网卡权限。仅已注册出口可自动恢复共享。",22,166,804,48,14,false,Muted);
            silentExit=Add(startSettings,new CheckBox{Text=host.Attach?"退出管理窗口后保留独立节点":"退出托盘时仅关闭界面，让节点静默运行（不勾选则停止节点）",Enabled=false,AutoCheck=false,ForeColor=Ink,Cursor=Cursors.Hand},22,216,804,44);
            silentExit.Click+=(s,e)=>SaveTrayExit();
            Btn(startSettings,"一键恢复网络",22,268,350,()=>BeginMaintenance(false),true);
            Btn(startSettings,"卸载与恢复",431,268,350,()=>BeginMaintenance(true));
            linkSettings=Box(pages[3],0,342,850,270,"组网连接");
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
            versionSettings=Box(pages[3],0,630,850,121,"");
            Txt(versionSettings,"版本与兼容性",22,14,540,32,18,true);
            checkRelease=Btn(versionSettings,"检查更新",644,12,184,()=>CheckForRelease(true));
            checkRelease.Enabled=false;
            coreStatus=Txt(versionSettings,"正在核对核心版本…",22,50,804,62,13,false,Muted);
        }
    }
}
