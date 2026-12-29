using System;
using System.Diagnostics;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace Norain {
    // The embedded CLI owns the version comparison. Never open a URL from JSON.
    internal sealed class ReleaseCheck {
        public string current, latest, tag, status;
        internal bool Required { get { return status=="required"; } }
        internal bool Newer { get { return Required||status=="optional"; } }
        internal string Page { get { return "https://github.com/Umpluviel/norain/releases/tag/"+tag; } }
        internal static async Task<ReleaseCheck> Read(Func<Task<string>> query){
            ReleaseCheck r;
            try{
                var text=await query();
                r=new JavaScriptSerializer{MaxJsonLength=2048}.Deserialize<ReleaseCheck>(text);
            }catch(Exception){
                // An unavailable release service is not a startup or node error.
                return null;
            }
            if(r==null||r.current!=Program.Version||(!r.Newer&&r.status!="current")||
               string.IsNullOrEmpty(r.latest)||r.latest.Length>64||
               !Regex.IsMatch(r.latest,@"\A(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\z")||
               (r.tag!=r.latest&&r.tag!="v"+r.latest))return null;
            return r;
        }
    }

    public sealed partial class Host {
        internal Task<ReleaseCheck> LatestRelease(){
            // No profile, network alias, credentials or peer information are needed.
            return ReleaseCheck.Read(()=>RunEmbeddedCLI(new[]{"upgrade","latest","-json"}));
        }
    }

    sealed partial class Shell {
        Button checkRelease;
        DateTime nextReleaseCheck;
        string dismissedVersion;
        bool checkingRelease;

        void EnableReleaseChecks(){
            checkRelease.Enabled=true;
            if(!host.IsPrimary)return;
            // Defer until a restored installation has finished its health check.
            if(Program.Recovering)nextReleaseCheck=DateTime.UtcNow.AddMinutes(1);
            timer.Tick+=(s,e)=>CheckForRelease(false);
            CheckForRelease(false);
        }
        bool CanPrompt(){
            return !closing&&!IsDisposed&&Visible&&WindowState!=FormWindowState.Minimized&&
                   Enabled&&!busy&&Form.ActiveForm==this;
        }

        async void CheckForRelease(bool manual){
            if(checkingRelease||!CanPrompt()||(!manual&&DateTime.UtcNow<nextReleaseCheck))return;
            checkingRelease=true;
            checkRelease.Enabled=false;
            checkRelease.Text="检查中…";
            try{
                var result=await host.LatestRelease();
                if(closing||IsDisposed)return;
                nextReleaseCheck=DateTime.UtcNow.AddHours(result==null?1:24);
                if(result==null){
                    if(manual)Note("暂时无法检查更新，请稍后再试。");
                    return;
                }
                if(!result.Newer){
                    if(manual)Note("没有更高的正式版。GitHub 最新正式版为 "+result.latest+"。");
                    return;
                }
                if(!result.Required&&!manual&&result.latest==dismissedVersion)return;
                // Do not interrupt another dialog or show a stale prompt on tray restore.
                if(!CanPrompt()){
                    nextReleaseCheck=DateTime.UtcNow.AddSeconds(10);
                    return;
                }
                using(var dialog=Dialog(result.Required?"Norain 强制更新":"Norain 更新提醒",508,256)){
                    PopulateReleaseDialog(dialog,result,page=>{
                        using(Process.Start(new ProcessStartInfo(page){UseShellExecute=true})){}
                    });
                    dialog.ShowDialog(this);
                }
                if(closing||IsDisposed)return;
                if(result.Required){
                    // No dismiss-and-continue option. Leave both hosted and attached cores alone.
                    Hide();
                    nextReleaseCheck=DateTime.MinValue;
                }else dismissedVersion=result.latest;
            }finally{
                checkingRelease=false;
                if(!closing&&!IsDisposed){
                    checkRelease.Enabled=true;
                    checkRelease.Text="检查更新";
                }
            }
        }

        internal static void PopulateReleaseDialog(Form d,ReleaseCheck release,Action<string> open){
            bool required=release.Required;
            Txt(d,required?"需要更新到新主版本":"发现新正式版",24,18,460,36,21,true,required?Red:Accent);
            Txt(d,"当前版本  "+release.current+"     →     正式版  "+release.latest,24,64,460,32,15,true);
            var detail=Txt(d,required?
                "请前往 GitHub 更新后再使用管理窗口。\n关闭提示会返回托盘，节点继续运行。":
                "可以前往 GitHub 查看更新内容并下载安装包，也可以稍后更新。",
                24,104,460,66,14,false,Muted);
            var back=Btn(d,required?"返回托盘":"暂不更新",202,194,126,()=>d.Close());
            d.CancelButton=back;
            d.AcceptButton=Btn(d,"前往更新",340,194,144,()=>{
                try{
                    open(release.Page);
                    d.DialogResult=DialogResult.OK;
                }catch(Exception){
                    detail.Text="无法打开浏览器。请访问 github.com/Umpluviel/norain/releases 查看正式版。";
                }
            },true);
        }
    }
}
