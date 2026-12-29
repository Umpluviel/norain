using System;
using System.IO;
using System.Drawing;
using System.Windows.Forms;

namespace Norain {
    internal static class MaintenanceMenu {
        static bool Confirm(IWin32Window owner,string text){
            return MessageBox.Show(owner,text,"Norain · 确认操作",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2)==DialogResult.Yes;
        }
        static string Select(IWin32Window owner,bool uninstall,bool allowInstall,bool attached){
            using(var font=new Font("Microsoft YaHei UI",10f))
            using(var dialog=new Form{Text=uninstall?"选择卸载方式":"卸载与恢复",StartPosition=owner==null?FormStartPosition.CenterScreen:FormStartPosition.CenterParent,
                FormBorderStyle=FormBorderStyle.FixedDialog,MaximizeBox=false,MinimizeBox=false,AutoSize=true,AutoSizeMode=AutoSizeMode.GrowAndShrink,
                Font=font,BackColor=Color.White,ForeColor=Color.FromArgb(21,49,55)}){
                string chosen=null;
                var panel=new FlowLayoutPanel{FlowDirection=FlowDirection.TopDown,AutoSize=true,WrapContents=false,Padding=new Padding(14)};
                dialog.Controls.Add(panel);
                Action<string,string,string,bool> row=(id,label,detail,enabled)=>{
                    var button=new Button{Text=label,Enabled=enabled,AutoSize=true,MinimumSize=new Size(410,40),FlatStyle=FlatStyle.System};
                    button.Click+=(s,e)=>{chosen=id;dialog.Close();};
                    panel.Controls.Add(button);
                    panel.Controls.Add(new Label{AutoSize=true,Text=detail,Margin=new Padding(6,0,6,12)});
                };
                if(uninstall){
                    row("uninstall","保留配置卸载","移除程序，保留设备身份、网络、授权和传输记录。",true);
                    row("uninstall -purge","完全卸载","删除本安装的所有网络身份、授权和设置。收发的文件保留。",true);
                }else{
                    row("repair","修复程序文件","使用同版本的 Windows ZIP 补回丢失或损坏的程序文件。",!attached&&allowInstall);
                    row("uninstall","卸载 Norain…",allowInstall?"下一步选择保留配置或完全卸载。":"请从已安装版本的主网络进入修复或卸载。",!attached&&allowInstall);
                    row("reset","恢复初始设置","重置当前网络偏好并撤销出口授权，保留程序、身份和成员。",!attached);
                    row("recover -force","强制恢复网络","断网时停止本机所有 Norain 节点，恢复全局网络，保留程序。",true);
                }
                var cancel=new Button{Text="取消",AutoSize=true,DialogResult=DialogResult.Cancel};
                dialog.CancelButton=cancel;panel.Controls.Add(cancel);
                dialog.ShowDialog(owner);
                return chosen;
            }
        }
        internal static string Choose(IWin32Window owner,bool allowInstall,bool attached){
            string action=Select(owner,false,allowInstall,attached);
            if(action=="uninstall")action=Select(owner,true,true,false);
            if(action==null)return null;
            string detail;
            switch(action){
                case "uninstall -purge":
                    detail="将永久删除本安装主网络及所有子网络的私钥、成员表、授权、设置及传输记录。无法用原身份重新加入。确认完全卸载？";
                    break;
                case "uninstall":detail="将退出并卸载 Norain，保留网络和个人配置。请先关闭其他网络。继续？";break;
                case "recover -force":detail="将停止本机所有 Norain 节点，代理和传输会中断。恢复 Norain 改动的全局 DNS、路由和手动代理，保留程序和身份。继续？";break;
                case "reset":detail="将退出当前网络核心，恢复默认偏好并撤销本机出口授权。保留设备身份、成员和传输记录。继续？";break;
                case "repair":
                    using(var pick=new OpenFileDialog{Title="选择官方同版本 Windows 便携 ZIP",Filter="Norain ZIP|*.zip",CheckFileExists=true}){
                        if(pick.ShowDialog(owner)!=DialogResult.OK)return null;
                        action+=" -package "+Host.Arg(pick.FileName);
                    }
                    detail="将退出节点并恢复清单内缺失或损坏的文件。请先关闭其他网络。继续？";
                    break;
                default:return null;
            }
            return Confirm(owner,detail)?action:null;
        }
    }
}
