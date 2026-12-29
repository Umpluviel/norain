using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace Norain {
    // Separate entry point. No host, tray, network connection or browser is started.
    static class UpdateTests {
        static void Check(bool ok,string error){ if(!ok)throw new Exception(error); }
        static ReleaseCheck Read(string text){
            return ReleaseCheck.Read(()=>Task.FromResult(text)).GetAwaiter().GetResult();
        }
        static string Reply(string version,string tag,string status){
            return new JavaScriptSerializer().Serialize(new{current=Program.Version,latest=version,tag=tag,status=status});
        }
        static void CheckDialog(bool required,string version,string tag,string folder){
            var r=Read(Reply(version,tag,required?"required":"optional"));
            Check(r!=null&&r.Newer&&r.Required==required,"incorrect prompt");
            using(var d=new Form{ClientSize=new Size(508,256),BackColor=Color.White,ForeColor=Color.FromArgb(21,49,55),ShowInTaskbar=false}){
                string target=null;
                Shell.PopulateReleaseDialog(d,r,page=>target=page);
                var buttons=d.Controls.OfType<Button>().ToArray();
                Check(d.Controls.OfType<Label>().Any(b=>b.Text.Contains(required?"必要更新":"可选更新")),"missing publisher policy");
                Check(buttons.Length==2&&((Button)d.CancelButton).Text==(required?"返回托盘":"暂不更新"),"wrong dismissal");
                Check(((Button)d.AcceptButton).Text=="前往更新","missing release action");
                Check(d.Controls.OfType<Label>().Any(b=>b.Text.Contains(version)&&b.Text.Contains(Program.Version)),"version pair missing");
                foreach(Control c in d.Controls)Check(d.ClientRectangle.Contains(c.Bounds),"control outside dialog");
                if(folder!=null)using(var image=new Bitmap(d.ClientSize.Width,d.ClientSize.Height)){
                    using(var g=Graphics.FromImage(image))g.Clear(d.BackColor);
                    foreach(Control child in d.Controls)child.DrawToBitmap(image,child.Bounds);
                    image.Save(Path.Combine(folder,required?"required.png":"optional.png"),System.Drawing.Imaging.ImageFormat.Png);
                }
                Check(target==null,"opened before user action");
                // Exercise the actual handler without focusing or showing a test window.
                typeof(Button).GetMethod("OnClick",BindingFlags.NonPublic|BindingFlags.Instance).Invoke(d.AcceptButton,new object[]{EventArgs.Empty});
                Check(target=="https://github.com/Umpluviel/norain/releases/tag/"+tag&&d.DialogResult==DialogResult.OK,"unsafe release target");
            }
        }
        [STAThread] static int Main(string[] args){
            try{
                var current=Read(Reply("3.0.1","3.0.1","current"));
                Check(current!=null&&!current.Newer,"older release prompted");
                foreach(string raw in new[]{"","bad","null","{}",Reply("","","unavailable"),Reply("4.0.0","4.0.0","invalid"),
                    Reply("4.0.0","../4.0.0","required"),Reply("4.0.0","v4.0.1","required"),Reply("4.0.0-beta","4.0.0-beta","required"),
                    Reply("4.0.0","4.0.0","required").Replace(Program.Version,"unexpected"),new string('x',5000)})
                    Check(Read(raw)==null,"untrusted response accepted");
                Check(ReleaseCheck.Read(()=>{throw new IOException("offline");}).GetAwaiter().GetResult()==null,"failed launch prompted");
                Check(ReleaseCheck.Read(()=>Task.FromException<string>(new TimeoutException())).GetAwaiter().GetResult()==null,"timeout prompted");
                Console.WriteLine("PASS offline, timeout, invalid, preview, stale and current results do not prompt.");
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                var folder=args.Length==0?null:args[0];
                CheckDialog(true,"3.9.1","v3.9.1",folder);
                CheckDialog(false,"4.0.0","4.0.0",folder);
                Console.WriteLine("PASS optional and required prompts, actions and official release URLs.");
                return 0;
            }catch(Exception e){Console.Error.WriteLine(e);return 1;}
        }
    }
}
