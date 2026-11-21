using System;
using System.Collections;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using Message = System.Collections.Generic.Dictionary<string, object>;

namespace Latchport
{
    internal sealed partial class Workbench
    {
        private Window Dialog(string title, StackPanel content, double width)
        {
            var dialog = new Window {
                Owner=window,Title=title,Width=width,SizeToContent=SizeToContent.Height,
                MaxHeight=SystemParameters.WorkArea.Height-24,WindowStartupLocation=WindowStartupLocation.CenterOwner,
                ResizeMode=ResizeMode.NoResize,ShowInTaskbar=false,
                Content=new ScrollViewer { Content=content,VerticalScrollBarVisibility=ScrollBarVisibility.Auto }
            };
            Appearance.AttachTitle(dialog);
            return dialog;
        }

        private TextBlock Note(Panel panel, string text)
        {
            var label=new TextBlock {Text=text,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,5,0,5),
                                     Style=(Style)window.FindResource("Subtitle")};
            panel.Children.Add(label); return label;
        }

        private TextBox Field(Panel panel,string label,string value)
        {
            Note(panel,label);
            var box=new TextBox {Text=value,Margin=new Thickness(0,0,0,5)};
            System.Windows.Automation.AutomationProperties.SetName(box,label);
            panel.Children.Add(box); return box;
        }

        private Button ActionButton(Panel panel,string caption,Action action,bool primary=false)
        {
            var button=new Button {Content=caption,Margin=new Thickness(0,4,7,4)};
            if(primary) button.Style=(Style)window.FindResource("Primary");
            button.Click+=delegate {action();}; panel.Children.Add(button); return button;
        }

        private async Task ShowSettings()
        {
            StartEngine();
            var data=(Message)await Send("settings");
            var panel=new StackPanel {Margin=new Thickness(21,16,21,16)};
            var dialog=Dialog("连接设置",panel,495);
            var choices=new WrapPanel(); panel.Children.Add(choices);
            var local=new RadioButton {Content="本机使用"};
            var lan=new RadioButton {Content="提供局域网服务"};
            var remote=new RadioButton {Content="连接远端"};
            foreach(var radio in new[]{local,lan,remote}) choices.Children.Add(radio);
            var fields=new StackPanel(); panel.Children.Add(fields);
            var host=Field(fields,"服务器主机名或 IPv4 地址","");
            var port=Field(fields,"端口","");
            var remoteTrust=new StackPanel(); fields.Children.Add(remoteTrust);
            var ca=Field(remoteTrust,"可信 CA 公共证书",(string)data["remote_ca"]);
            ActionButton(remoteTrust,"选择证书…",delegate {
                var choose=new OpenFileDialog {Filter="CA 证书|*.crt;*.pem;*.cer|所有文件|*.*"};
                if(choose.ShowDialog(dialog)==true) ca.Text=choose.FileName;
            });
            var help=Note(panel,"");
            if(isAdmin && File.Exists(publicCa)) {
                var access=new StackPanel {Margin=new Thickness(0,8,0,4)}; panel.Children.Add(access);
                Note(access,"当前服务地址   "+endpoint);
                var publicInfo=Field(access,"当前服务的公开 CA",publicCa); publicInfo.IsReadOnly=true;
                ActionButton(access,"导出公开 CA…",delegate {
                    var save=new SaveFileDialog {FileName="Latchport-CA.crt",Filter="CA 证书|*.crt"};
                    if(save.ShowDialog(dialog)==true) {
                        try { if (!String.Equals(Path.GetFullPath(save.FileName),Path.GetFullPath(publicCa),StringComparison.OrdinalIgnoreCase))
                                  File.Copy(publicCa,save.FileName,true);
                              help.Text="已保存公开 CA 证书。"; }
                        catch(Exception e) { help.Text=e.Message; }
                    }
                });
                var rotate=ActionButton(access,"撤销并更换服务证书…",async delegate {
                    if (MessageBox.Show(dialog,"所有客户端将断开，可在重新登录后继续未完成的传输。公开 CA 和已绑定的设备保持有效。确定撤销当前证书并生成新密钥？",
                        "更换服务证书",MessageBoxButton.OKCancel,MessageBoxImage.Warning,MessageBoxResult.Cancel)!=MessageBoxResult.OK) return;
                    access.IsEnabled=false;
                    try {
                        await Send("rotate");
                        dialog.Close();
                        await Connect();
                        Notice("旧服务证书已撤销，新证书已验证。请重新登录。");
                    } catch(Exception e) {help.Text=e.Message;}
                    finally {access.IsEnabled=true;}
                });
                System.Windows.Automation.AutomationProperties.SetAutomationId(rotate,"RotateCertificate");
            }
            Action update=delegate {
                bool isRemote=remote.IsChecked==true;
                fields.Visibility=local.IsChecked==true ? Visibility.Collapsed : Visibility.Visible;
                remoteTrust.Visibility=isRemote ? Visibility.Visible : Visibility.Collapsed;
                host.Text=(string)data[isRemote?"remote_host":"host"]; port.Text=Convert.ToString(data[isRemote?"remote_port":"port"]);
                help.Text=local.IsChecked==true ? "仅此电脑可以连接。本机多个窗口共用一个服务。" :
                    isRemote ? "使用服务管理者提供的地址和公开 CA 证书验证服务器。" :
                               "填写其他电脑可访问的地址。客户端需要信任此服务的公开 CA。";
            };
            foreach(var radio in new[]{local,lan,remote}) radio.Checked+=delegate {update();};
            string mode=(string)data["mode"]; (mode=="lan"?lan:mode=="remote"?remote:local).IsChecked=true;
            Note(panel,"保存后关闭此窗口。更改监听地址时，关闭所有本机窗口并断开远端会话，再次启动生效。");
            var error=Note(panel,""); error.SetResourceReference(TextBlock.ForegroundProperty,"Error"); error.Visibility=Visibility.Collapsed;
            var buttons=new WrapPanel(); panel.Children.Add(buttons);
            ActionButton(buttons,"保存并关闭窗口",async delegate {
                try {
                    await Send("configure",new {mode=local.IsChecked==true?"local":lan.IsChecked==true?"lan":"remote",
                                                host=host.Text.Trim(),port=port.Text.Trim(),ca=ca.Text.Trim()});
                    dialog.Close(); window.Close();
                } catch(Exception e) {error.Visibility=Visibility.Visible;error.Text=e.Message;}
            },true);
            ActionButton(buttons,"返回",delegate {dialog.Close();});
            dialog.ShowDialog();
        }

        private async Task ShowRates()
        {
            var users = ((IEnumerable)await Send("rates")).Cast<Message>().ToList();
            var panel = new StackPanel {Margin=new Thickness(22,15,22,18)};
            var dialog = Dialog("按账号管理带宽",panel,452);
            Note(panel,"账号");
            var list = new ListBox {MaxHeight=162, MinHeight=40};
            System.Windows.Automation.AutomationProperties.SetName(list,"账号列表");
            foreach (var user in users) list.Items.Add((string)user["name"]);
            panel.Children.Add(list);
            var speedLabel = Note(panel,"传输速度上限");
            speedLabel.Margin = new Thickness(0,15,0,6);
            var choices = new System.Windows.Controls.Primitives.UniformGrid {Rows=1, Columns=4};
            panel.Children.Add(choices);
            foreach (int mib in new[]{2,4,8,0}) {
                var choice = new RadioButton {
                    GroupName="Speed", Content=mib == 0 ? "不限速" : mib+" MiB/s",
                    Tag=(long)mib*1024*1024, Style=(Style)window.FindResource("SpeedChoice")
                };
                System.Windows.Automation.AutomationProperties.SetAutomationId(choice, "Speed"+mib);
                choices.Children.Add(choice);
            }
            Note(panel,"同一账号的上传、下载和并行任务共享此速度上限。");
            var feedback = Note(panel,users.Count == 0 ? "注册账号后即可设置速度。" : "");
            System.Windows.Automation.AutomationProperties.SetAutomationId(feedback,"RateFeedback");
            var buttons = new WrapPanel();
            panel.Children.Add(buttons);
            bool saving = false;
            Button apply = null;
            Action update = delegate {
                apply.IsEnabled = !saving && list.SelectedIndex >= 0 &&
                    choices.Children.OfType<RadioButton>().Any(c => c.IsChecked == true);
            };
            apply = ActionButton(buttons,"应用",async delegate {
                var selected = choices.Children.OfType<RadioButton>().FirstOrDefault(c => c.IsChecked == true);
                if (selected == null || list.SelectedIndex < 0 || saving) return;
                var user = users[list.SelectedIndex];
                long rate = (long)selected.Tag;
                saving = true;
                list.IsEnabled = choices.IsEnabled = false;
                update();
                try {
                    await Send("setRate",new {name=user["name"],rate=rate});
                    user["rate"] = rate;
                    feedback.Text = "已更新 "+user["name"]+" 的速度上限。";
                } catch (Exception e) { feedback.Text = e.Message; }
                finally { saving = false; list.IsEnabled = choices.IsEnabled = true; update(); }
            },true);
            ActionButton(buttons,"完成",delegate {dialog.Close();});
            foreach (RadioButton choice in choices.Children) choice.Checked += delegate {update();};
            list.SelectionChanged += delegate {
                if (list.SelectedIndex < 0) {update(); return;}
                long current = Convert.ToInt64(users[list.SelectedIndex]["rate"]);
                foreach (RadioButton choice in choices.Children) choice.IsChecked = (long)choice.Tag == current;
                feedback.Text = choices.Children.OfType<RadioButton>().Any(c => c.IsChecked == true) ? "" :
                    "当前上限为 "+FileRow.FormatBytes(current)+"/s。选择新的速度并应用即可更改。";
                update();
            };
            choices.IsEnabled = users.Count > 0;
            if (users.Count > 0) list.SelectedIndex = Math.Max(0,users.FindIndex(u=>(string)u["name"]==account));
            update();
            dialog.ShowDialog();
        }

        private void DeviceMenu()
        {
            var button=Button("Identity");
            var menu=new ContextMenu {PlacementTarget=button,Placement=System.Windows.Controls.Primitives.PlacementMode.Bottom};
            if(keyLogin) {
                menu.Items.Add(new MenuItem {Header="使用密码登录后可管理密钥",IsEnabled=false});
            } else {
                foreach(string op in new[]{"bind","unbind"}) {
                    string command=op;
                    var item=new MenuItem {Header=op=="bind"?"绑定本机设备密钥":"撤销此账号的设备密钥"};
                    item.Click+=delegate {Guard(async delegate {
                        await Send(command);
                        Notice(command=="bind" ? "设备已绑定，下次可使用设备密钥登录。" : "设备公钥已撤销。");
                    });};
                    menu.Items.Add(item);
                }
            }
            button.ContextMenu=menu; menu.IsOpen=true;
        }
    }
}
