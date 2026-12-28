using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace Norain {
    sealed partial class Shell {
        ComboBox to;
        ListView jobs;
        TextBox sources;
        Label jobSummary;
        Button send,accept,reject,pause,cancel;
        ProgressBar progress;
        void FilesPage(){
            var page=pages[2];
            var add=Box(page,0,0,850,211,"发送文件");
            Txt(add,"接收成员",21,57,192);to=Pick(add,21,87,215);
            sources=Input(add,254,59,571,88,true);
            sources.AllowDrop=true;
            sources.DragEnter+=(s,e)=>e.Effect=e.Data.GetDataPresent(DataFormats.FileDrop)?DragDropEffects.Copy:DragDropEffects.None;
            sources.DragDrop+=(s,e)=>AppendSources((string[])e.Data.GetData(DataFormats.FileDrop));
            Txt(add,"支持拖入文件和文件夹。",22,123,227,56,13,false,Muted);
            Btn(add,"添加文件",254,158,110,()=>{
                using(var d=new OpenFileDialog{Multiselect=true,RestoreDirectory=true})if(d.ShowDialog(this)==DialogResult.OK)AppendSources(d.FileNames);
            });
            Btn(add,"添加文件夹",375,158,120,()=>{
                using(var d=new FolderBrowserDialog{Description="选择要发送的文件夹"})if(d.ShowDialog(this)==DialogResult.OK)AppendSources(new[]{d.SelectedPath});
            });
            Btn(add,"清空",506,158,77,()=>sources.Clear());
            send=Btn(add,"发送到设备",684,158,141,()=>{
                var paths=sources.Lines.Where(s=>!string.IsNullOrWhiteSpace(s)).Select(s=>s.Trim().Trim('"')).ToArray();
                if(paths.Length==0||paths.Any(x=>!Path.IsPathRooted(x))){Note("请添加文件或输入绝对路径，每行一项。",true);return;}
                var old=sources.Text;
                Act(new{Action="send",Peer=to.Text,Paths=paths},r=>{if(sources.Text==old)sources.Clear();Note("已发送请求，等待接收方确认。");});
            },true);
            var c=Box(page,0,228,850,341,"传输任务");
            jobs=Grid(c,20,56,809,137,"名称|202","方向|72","对方|110","状态|94","进度|184","速度|111");
            jobs.SelectedIndexChanged+=(s,e)=>Selection();jobs.DoubleClick+=(s,e)=>Details();
            jobSummary=Txt(c,"暂无任务",22,199,799,34,13,false,Muted);
            progress=Add(c,new ProgressBar{Maximum=1000},22,239,802,8);
            accept=Btn(c,"确认接收",22,275,120,()=>{
                var j=Selected();if(j==null)return;
                using(var d=new FolderBrowserDialog{Description="来自 "+j.Device+" 的 "+j.Files.Length+" 项内容，共 "+SizeText(j.Total)+"。选择接收目录"}){
                    if(d.ShowDialog(this)==DialogResult.OK)Act(new{Action="accept",ID=j.ID,Folder=d.SelectedPath});
                }
            },true);
            reject=Btn(c,"拒绝",153,275,85,()=>TaskOp("reject"));
            pause=Btn(c,"暂停",249,275,92,()=>TaskOp("pause"));
            cancel=Btn(c,"取消任务",352,275,117,()=>TaskOp("cancel"));
            Btn(c,"清单与校验值",660,275,164,Details);
            Selection();
        }
        void AppendSources(string[] paths){sources.Lines=sources.Lines.Concat(paths).Distinct().ToArray();}
        Job Selected(){
            if(state==null||jobs.SelectedItems.Count==0)return null;
            return state.Jobs.FirstOrDefault(j=>j.ID==jobs.SelectedItems[0].Name);
        }
        void Details(){
            var j=Selected();if(j==null){Note("请先选择一项任务",true);return;}
            ShowText("文件清单与 SHA-256",j.ID+"\n"+j.Folder+"\n"+string.Join("\n",j.Files.Select(v=>v.Name+"  "+SizeText(v.Size)+"\n"+v.SHA256)));
        }
        void TaskOp(string op){
            var j=Selected();if(j==null)return;
            if(op=="pause"&&j.State=="paused")op="resume";
            if((op=="reject"||op=="cancel")&&!Ask("确认"+(op=="cancel"?"取消":"拒绝")+"这项传输？"))return;
            Act(new{Action=op,ID=j.ID});
        }
        void Selection(){
            var j=Selected();bool live=j!=null&&j.Active;
            accept.Enabled=reject.Enabled=live&&j.CanAccept;
            pause.Enabled=live&&j.State!="pending";cancel.Enabled=live;
            pause.Text=j!=null&&j.State=="paused"?"继续":"暂停";
            progress.Value=j==null?0:j.Percent;
            jobSummary.Text=j==null?(jobs.Items.Count==0?"暂无任务，收到文件请求后可在此确认。":"请选择任务查看进度或确认接收。"):
                !string.IsNullOrEmpty(j.Error)?j.Error:j.Files.Length+" 项   ·   "+SizeText(j.Done)+" / "+SizeText(j.Total)+"     "+j.Folder;
        }
        void UpdateFiles(){
            var s=state;
            Sync(to,s==null?new string[0]:s.Peers.Select(m=>m.Name).ToArray());send.Enabled=to.SelectedIndex>=0;
            Rows(jobs,(s==null?new Job[0]:s.Jobs).Select(j=>new ListViewItem(new[]{
                j.Caption,j.DirectionText,j.Device,j.StatusText,j.ProgressText,j.SpeedText}){Name=j.ID}).ToArray());
            Selection();
        }
    }
}
