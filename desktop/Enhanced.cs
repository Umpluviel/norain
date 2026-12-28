using System;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace Norain {
    sealed partial class Shell {
        void EditEnhanced(){
            using(var d=Dialog("增强自动分流",646,453)){
                Txt(d,"优先规则",22,13,400,36,18,true);
                Txt(d,"从上到下匹配，第一条命中即生效。其余流量自动分流。",22,51,602,29,14,false,Muted);
                var kind=Pick(d,22,95,147);
                kind.Items.AddRange(new[]{"域名及子域名","完整域名","IPv4 网段","IPv6 网段"});
                kind.SelectedIndex=0;
                var targetText=Input(d,178,95,233);
                var action=Pick(d,421,95,94);
                action.Items.AddRange(new[]{"直连","代理"});action.SelectedIndex=0;
                var list=Input(d,22,170,602,199,true);
                list.Text=rules.Replace("\r\n","\n").Replace("\n","\r\n");
                Txt(d,"可直接编辑下方列表。网段示例  192.0.2.0/24，域名示例  example.org",22,132,605,29,13,false,Muted);
                Btn(d,"添加",525,92,99,()=>{
                    var value=targetText.Text.Trim();
                    if(value==""||value.Contains(",")){targetText.Focus();return;}
                    string type=new[]{"DOMAIN-SUFFIX","DOMAIN","IP-CIDR","IP-CIDR6"}[kind.SelectedIndex];
                    string text=type+","+value+","+(action.SelectedIndex==0?"DIRECT":"PROXY");
                    list.Text=(list.Text.TrimEnd()+"\r\n"+text).TrimStart();
                    list.SelectionStart=list.Text.Length;list.ScrollToCaret();targetText.Clear();
                });
                Btn(d,"取消",388,391,100,()=>d.Close());
                Button apply=null;
                apply=Btn(d,"保存并应用",498,391,126,async ()=>{
                    string text=list.Text.Trim();
                    apply.Enabled=false;
                    try{
                        await host.Request(new{Action="explain",Name="example.org",Mode="enhanced",Rules=text});
                        if(d.IsDisposed)return;
                        Directory.CreateDirectory(host.Folder);
                        File.WriteAllText(RulesPath,text,new UTF8Encoding(false));
                        bool live=state!=null&&state.Mode=="enhanced";
                        if(live)await host.Request(new{Action="rules",Rules=text});
                        ruleSets[1]=text;prediction.Text="";
                        Note(live?"优先规则已更新，新连接立即生效。":"规则已保存，启用增强自动分流后生效。");
                        d.Close();
                    }catch(Exception ex){
                        if(!d.IsDisposed){apply.Enabled=true;MessageBox.Show(d,ex.Message,"增强自动分流");}
                    }
                },true);
                d.ShowDialog(this);
            }
        }
    }
}
