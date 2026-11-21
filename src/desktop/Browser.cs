using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Forms = System.Windows.Forms;

namespace Latchport
{
    internal sealed partial class Workbench
    {
        private const string RemoteDrop = "Latchport.RemoteFiles";
        private Point pointerDown;
        private ListView dragSource;
        private bool deferSelection;
        private bool navigating, pathEditing, updatingFileList;
        private int browseGeneration;
        private CancellationTokenSource browseCancellation;

        private static List<FileRow> ReadDirectory(DirectoryInfo directory, CancellationToken cancellation)
        {
            var entries = new List<FileRow>();
            foreach (var item in directory.EnumerateFileSystemInfos()) {
                cancellation.ThrowIfCancellationRequested();
                try {
                    if ((item.Attributes & (FileAttributes.Hidden | FileAttributes.System)) != 0) continue;
                    var file = item as FileInfo;
                    entries.Add(new FileRow {
                        Name=item.Name, FullPath=item.FullName, Directory=file==null, Size=file==null?0:file.Length
                    });
                } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
            cancellation.ThrowIfCancellationRequested();
            return entries.OrderByDescending(r=>r.Directory).ThenBy(r=>r.Name,StringComparer.CurrentCultureIgnoreCase).ToList();
        }

        private static T VisualChild<T>(DependencyObject parent) where T : DependencyObject
        {
            if (parent is T) return (T)parent;
            for (int index=0; index<VisualTreeHelper.GetChildrenCount(parent); index++) {
                var child = VisualChild<T>(VisualTreeHelper.GetChild(parent,index));
                if (child != null) return child;
            }
            return null;
        }

        private static ListViewItem VisibleAnchor(ListView list, FrameworkElement viewport, int first, HashSet<FileRow> retained)
        {
            var panel = VisualChild<VirtualizingStackPanel>(list);
            if (panel == null) return null;
            ListViewItem anchor = null;
            double best = viewport.ActualHeight;
            foreach (var item in panel.Children.OfType<ListViewItem>()) {
                var row = item.Content as FileRow;
                if (row == null) continue;
                double top = item.TranslatePoint(new Point(),viewport).Y;
                if (top >= best || top + item.ActualHeight <= 0) continue;
                int index = list.ItemContainerGenerator.IndexFromContainer(item);
                if (index >= 0 && (index < first || retained.Contains(row))) {
                    anchor = item;
                    best = top;
                }
            }
            return anchor;
        }

        private void UpdateFileList(ListView list, List<FileRow> entries, bool refresh)
        {
            var rows = list.ItemsSource as ObservableCollection<FileRow>;
            if (!refresh || rows == null) {
                list.ItemsSource = new ObservableCollection<FileRow>(entries);
                var viewer = VisualChild<ScrollViewer>(list);
                if (viewer != null) viewer.ScrollToTop();
                return;
            }

            int first = 0;
            while (first < rows.Count && first < entries.Count && rows[first].Name == entries[first].Name &&
                   rows[first].Directory == entries[first].Directory) {
                rows[first].Size = entries[first].Size;
                entries[first] = rows[first];
                first++;
            }
            if (first == rows.Count && first == entries.Count) return;

            var positions = new Dictionary<string,int>(StringComparer.Ordinal);
            for (int i = first; i < rows.Count; i++) positions.Add(rows[i].Name, i);
            var retained = new HashSet<FileRow>();
            int previous = first - 1;
            for (int i = first; i < entries.Count; i++) {
                int index;
                if (positions.TryGetValue(entries[i].Name, out index) && index > previous &&
                    rows[index].Directory == entries[i].Directory) {
                    previous = index;
                    rows[index].Size = entries[i].Size;
                    entries[i] = rows[index];
                    retained.Add(rows[index]);
                }
            }
            // Limit individual WPF collection notifications when a large part of the directory changes.
            bool bulk = (rows.Count - first) + (entries.Count - first) - 2 * retained.Count > 64;
            var selected = new HashSet<string>(list.SelectedItems.Cast<FileRow>().Select(row => row.Name),StringComparer.Ordinal);
            var scroll = VisualChild<ScrollViewer>(list);
            double offset = scroll == null ? 0 : scroll.VerticalOffset;
            var viewport = offset > 0 ? VisualChild<ScrollContentPresenter>(scroll) : null;
            var anchor = viewport == null ? null : VisibleAnchor(list,viewport,first,retained);
            var anchorRow = anchor == null ? null : (FileRow)anchor.Content;
            double anchorY = anchor == null ? 0 : anchor.TranslatePoint(new Point(),viewport).Y;
            updatingFileList = true;
            try {
                if (bulk) {
                    list.ItemsSource = new ObservableCollection<FileRow>(entries);
                } else {
                    for (int i = rows.Count - 1; i >= first; i--)
                        if (!retained.Contains(rows[i])) rows.RemoveAt(i);
                    for (int i = first; i < entries.Count; i++)
                        if (!retained.Contains(entries[i])) rows.Insert(i, entries[i]);
                }
                selected.ExceptWith(list.SelectedItems.Cast<FileRow>().Select(row => row.Name));
                if (selected.Count != 0)
                    foreach (FileRow row in list.Items)
                        if (selected.Remove(row.Name)) list.SelectedItems.Add(row);
                if (offset > 0) {
                    list.UpdateLayout();
                    if (anchorRow != null) {
                        anchor = list.ItemContainerGenerator.ContainerFromItem(anchorRow) as ListViewItem;
                        if (anchor == null) {
                            list.ScrollIntoView(anchorRow);
                            list.UpdateLayout();
                            anchor = list.ItemContainerGenerator.ContainerFromItem(anchorRow) as ListViewItem;
                        }
                        if (anchor != null)
                            offset = scroll.VerticalOffset + anchor.TranslatePoint(new Point(),viewport).Y - anchorY;
                    }
                    scroll.ScrollToVerticalOffset(offset);
                    list.UpdateLayout();
                }
            } finally { updatingFileList = false; }
        }

        private void RefreshLocal()
        {
            if (browseCancellation != null) localRefreshAgain = true;
            else Browse(folder);
        }

        private async void Browse(string path)
        {
            if (String.IsNullOrWhiteSpace(path) || closing) return;
            if (browseCancellation != null) browseCancellation.Cancel();
            var cancellation = new CancellationTokenSource();
            browseCancellation = cancellation;
            int generation = ++browseGeneration;
            try {
                var directory = new DirectoryInfo(Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'))));
                bool sameDirectory = String.Equals(folder,directory.FullName,StringComparison.Ordinal);
                navigating = !sameDirectory;
                localFiles.IsEnabled = sameDirectory;
                Show("LocalLoading",navigating);
                Show("LocalEmpty",sameDirectory && localFiles.Items.Count == 0);
                if (navigating) Label("LocalLoading","正在读取 " + directory.Name + "…");
                UpdateButtons();
                var entries = await Task.Run(delegate { return ReadDirectory(directory,cancellation.Token); },cancellation.Token);
                if (closing || generation != browseGeneration) return;
                UpdateFileList(localFiles,entries,sameDirectory);
                folder = directory.FullName;
                UpdatePathDisplay();
                UpdateFileCounts();
            } catch (OperationCanceledException) { }
            catch (Exception e) {
                if (!closing && generation == browseGeneration) {
                    UpdatePathDisplay();
                    Notice("无法打开目录。" + e.Message,true);
                }
            } finally {
                if (!closing && generation == browseGeneration) {
                    navigating = false;
                    browseCancellation = null;
                    localFiles.IsEnabled = true;
                    Show("LocalLoading",false);
                    Show("LocalEmpty",localFiles.Items.Count==0);
                    UpdateButtons();
                    if (localRefreshAgain) {
                        localRefreshAgain = false;
                        Browse(folder);
                    }
                }
                cancellation.Dispose();
            }
        }

        private void CancelBrowsing()
        {
            browseGeneration++;
            if (browseCancellation != null) browseCancellation.Cancel();
        }

        private void UpdatePathDisplay()
        {
            if (!pathEditing) Get<TextBox>("LocalPath").Text = folder;
            var path = Button("PathDisplay");
            string caption = "选择本地目录";
            string parent = "";
            if (folder.Length != 0) {
                var directory = new DirectoryInfo(folder);
                caption = directory.Parent == null ? directory.FullName : directory.Name;
                parent = directory.Parent == null ? "" : directory.Parent.Name;
            }
            Label("PathCaption",caption);
            Label("PathParent",parent);
            Show("PathSeparator",parent.Length != 0);
            path.ToolTip = folder.Length == 0 ? "输入本地路径 (Ctrl+L)" : folder + "\n编辑完整路径 (Ctrl+L)";
        }

        private void EditPath()
        {
            pathEditing = true;
            Show("PathDisplay",false);
            Show("LocalPath",true);
            var location = Get<TextBox>("LocalPath");
            location.Text = folder;
            location.Focus();
            location.SelectAll();
        }

        private void EndPathEdit()
        {
            pathEditing = false;
            Show("LocalPath",false);
            Show("PathDisplay",true);
            UpdatePathDisplay();
        }

        private void UpdateFileCounts()
        {
            var selected = localFiles.SelectedItems.Cast<FileRow>().ToList();
            Label("LocalCount",selected.Count > 0
                ? "已选 " + selected.Count + " 项   ·   " + FileRow.FormatBytes(selected.Sum(r=>(double)r.Size))
                : localFiles.Items.Count + " 项");
            if (account.Length == 0) return;
            selected = remoteFiles.SelectedItems.Cast<FileRow>().ToList();
            Label("RemoteCount",account + "   ·   " + (selected.Count > 0
                ? "已选 " + selected.Count + " 项   ·   " + FileRow.FormatBytes(selected.Sum(r=>(double)r.Size))
                : remoteFiles.Items.Count + " 个文件"));
        }

        private void ParentFolder()
        {
            if (folder.Length==0) return;
            DirectoryInfo parent=Directory.GetParent(folder);
            if (parent!=null) Browse(parent.FullName);
        }

        private void PickFolder()
        {
            using (var dialog=new Forms.FolderBrowserDialog {Description="选择本地文件目录",SelectedPath=folder})
                if (dialog.ShowDialog()==Forms.DialogResult.OK) Browse(dialog.SelectedPath);
        }

        private async Task Enqueue(string direction,IEnumerable<FileRow> rows,string destination)
        {
            if (account.Length==0) { Notice("请先登录私有空间。",true); return; }
            if (navigating) { Notice("目录正在读取，请稍后添加任务。"); return; }
            var selection=rows.Where(r=>!r.Directory).ToList();
            int added=0, generation=session;
            var errors=new List<string>();
            foreach (var row in selection) {
                if (generation!=session) return;
                try {
                    string local=direction=="upload" ? row.FullPath : Path.Combine(destination,row.Name);
                    await Send("enqueue",new {direction=direction,local=local,name=row.Name});
                    added++;
                } catch (Exception e) { errors.Add(row.Name+"："+e.Message); }
            }
            if (errors.Count!=0) Notice(String.Join("；",errors),true);
            else if (added>0) Notice(added+" 个"+(direction=="upload"?"上传":"下载")+"任务已加入队列。");
        }

        private void UploadSelected() { Guard(delegate {return Enqueue("upload",localFiles.SelectedItems.Cast<FileRow>(),folder);}); }
        private void DownloadSelected() { Guard(delegate {return Enqueue("download",remoteFiles.SelectedItems.Cast<FileRow>(),folder);}); }

        private void AddMenu(ListView list,string caption,Action transfer)
        {
            var menu=new ContextMenu();
            var item=new MenuItem {Header=caption};
            item.Click+=delegate {transfer();};
            menu.Items.Add(item);
            var refresh=new MenuItem {Header="刷新"};
            refresh.Click+=delegate {if (list==localFiles) RefreshLocal(); else Guard(RefreshRemote);};
            menu.Items.Add(refresh);
            menu.Opened+=delegate {item.IsEnabled=!navigating && account.Length!=0 && list.SelectedItems.Cast<FileRow>().Any(r=>!r.Directory);};
            list.ContextMenu=menu;
            list.PreviewMouseRightButtonDown+=delegate(object sender,MouseButtonEventArgs e) {
                var row=RowUnder(list,e.OriginalSource as DependencyObject);
                if(row!=null && !list.SelectedItems.Contains(row)) list.SelectedItem=row;
            };
        }

        private static FileRow RowUnder(ListView list,DependencyObject source)
        {
            if(source==null) return null;
            var item=ItemsControl.ContainerFromElement(list,source) as ListViewItem;
            return item==null ? null : item.Content as FileRow;
        }

        private void AttachDrag(ListView list)
        {
            list.PreviewMouseLeftButtonDown+=delegate(object sender,MouseButtonEventArgs e) {
                pointerDown=e.GetPosition(list); dragSource=list;
                var row=RowUnder(list,e.OriginalSource as DependencyObject);
                deferSelection=e.ClickCount==1 && Keyboard.Modifiers==ModifierKeys.None && row!=null
                    && list.SelectedItems.Count>1 && list.SelectedItems.Contains(row);
                if(deferSelection) e.Handled=true;
            };
            list.PreviewMouseLeftButtonUp+=delegate(object sender,MouseButtonEventArgs e) {
                if(deferSelection && dragSource==list) {
                    var row=RowUnder(list,e.OriginalSource as DependencyObject);
                    if(row!=null) list.SelectedItem=row;
                }
                deferSelection=false; dragSource=null;
            };
            list.PreviewMouseMove+=delegate(object sender,MouseEventArgs e) {
                if(dragSource!=list || e.LeftButton!=MouseButtonState.Pressed || account.Length==0 || navigating) return;
                Point here=e.GetPosition(list);
                if(Math.Abs(here.X-pointerDown.X)<SystemParameters.MinimumHorizontalDragDistance
                    && Math.Abs(here.Y-pointerDown.Y)<SystemParameters.MinimumVerticalDragDistance) return;
                var rows=list.SelectedItems.Cast<FileRow>().Where(r=>!r.Directory).ToArray();
                dragSource=null; deferSelection=false;
                if(rows.Length==0) return;
                var data=new DataObject();
                if(list==localFiles) data.SetData(DataFormats.FileDrop,rows.Select(r=>r.FullPath).ToArray());
                else data.SetData(RemoteDrop,rows);
                DragDrop.DoDragDrop(list,data,DragDropEffects.Copy);
            };
            list.DragOver+=delegate(object sender,DragEventArgs e) {
                bool accepted=list==localFiles?e.Data.GetDataPresent(RemoteDrop):e.Data.GetDataPresent(DataFormats.FileDrop);
                e.Effects=accepted && account.Length!=0 && !navigating ? DragDropEffects.Copy : DragDropEffects.None; e.Handled=true;
            };
            list.Drop+=delegate(object sender,DragEventArgs e) {
                e.Handled=true;
                if(account.Length==0) return;
                if(list==localFiles && e.Data.GetDataPresent(RemoteDrop)) {
                    var rows=e.Data.GetData(RemoteDrop) as FileRow[];
                    var target=RowUnder(list,e.OriginalSource as DependencyObject);
                    if(rows!=null) Guard(delegate {return Enqueue("download",rows,target!=null && target.Directory?target.FullPath:folder);});
                } else if(list==remoteFiles && e.Data.GetDataPresent(DataFormats.FileDrop)) {
                    var paths=e.Data.GetData(DataFormats.FileDrop) as string[];
                    if(paths!=null) Guard(delegate {
                        return Enqueue("upload",paths.Where(File.Exists).Select(p=>new FileRow{Name=Path.GetFileName(p),FullPath=p}),folder);
                    });
                }
            };
        }

        private void AttachBrowserEvents()
        {
            Click("UpFolder", ParentFolder); Click("BrowseFolder", PickFolder);
            Click("Upload", UploadSelected); Click("Download", DownloadSelected);
            var location=Get<TextBox>("LocalPath");
            Click("PathDisplay",EditPath);
            location.KeyDown+=delegate(object s,KeyEventArgs e) {
                if(e.Key==Key.Enter) {
                    e.Handled=true;
                    string destination=location.Text;
                    EndPathEdit();
                    Browse(destination);
                    Button("PathDisplay").Focus();
                } else if(e.Key==Key.Escape) {
                    e.Handled=true;
                    EndPathEdit();
                    Button("PathDisplay").Focus();
                }
            };
            location.LostKeyboardFocus+=delegate {if(pathEditing && !location.IsKeyboardFocusWithin) EndPathEdit();};
            localFiles.MouseDoubleClick+=delegate(object s,MouseButtonEventArgs e) {
                var row=RowUnder(localFiles,e.OriginalSource as DependencyObject);
                if(row==null) return;
                if(row.Directory) Browse(row.FullPath); else UploadSelected();
            };
            remoteFiles.MouseDoubleClick+=delegate(object s,MouseButtonEventArgs e) {
                if(RowUnder(remoteFiles,e.OriginalSource as DependencyObject)!=null) DownloadSelected();
            };
            foreach (var view in new[]{localFiles,remoteFiles}) {
                var list=view;
                list.SelectionChanged+=delegate {if (!updatingFileList) { UpdateFileCounts(); UpdateButtons(); }};
                list.SizeChanged+=delegate {((GridView)list.View).Columns[0].Width=Math.Max(85,list.ActualWidth-173);};
                AttachDrag(list);
            }
            jobs.SizeChanged+=delegate {
                var columns=((GridView)jobs.View).Columns;
                double available=Math.Max(240,jobs.ActualWidth-367);
                columns[1].Width=available*0.59; columns[4].Width=available*0.41;
            };
            AddMenu(localFiles,"上传选中文件 →",UploadSelected); AddMenu(remoteFiles,"← 下载选中文件",DownloadSelected);
            window.PreviewKeyDown+=delegate(object s,KeyEventArgs e) {
                var mods=Keyboard.Modifiers;
                if(e.Key==Key.F5) { RefreshLocal(); if(account.Length!=0) Guard(RefreshRemote); }
                else if(mods==ModifierKeys.Control && e.Key==Key.U) UploadSelected();
                else if(mods==ModifierKeys.Control && e.Key==Key.D) DownloadSelected();
                else if(mods==ModifierKeys.Control && e.Key==Key.L) EditPath();
                else if(mods==ModifierKeys.Alt && e.SystemKey==Key.Up && folder.Length!=0) ParentFolder();
                else if(e.Key==Key.Enter && localFiles.IsKeyboardFocusWithin) {
                    var row=localFiles.SelectedItem as FileRow;
                    if(row!=null && row.Directory) Browse(row.FullPath); else UploadSelected();
                } else if(e.Key==Key.Enter && remoteFiles.IsKeyboardFocusWithin) DownloadSelected();
                else return;
                e.Handled=true;
            };
        }
    }
}
