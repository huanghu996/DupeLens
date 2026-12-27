import SwiftUI
import CryptoKit
import UniformTypeIdentifiers

let fm = FileManager.default
func bytes(_ n:Int64)->String { ByteCountFormatter.string(fromByteCount:n,countStyle:.file) }
struct File: Hashable {
    let url:URL, size:Int64, dev:Int32, ino:UInt64, sec:Int, nano:Int
    init?(_ u:URL) {
        var s = stat()
        guard lstat(u.path,&s)==0, s.st_mode & S_IFMT == S_IFREG, s.st_flags & 0x40000000 == 0 else {return nil}
        url=u; size=s.st_size; dev=s.st_dev; ino=s.st_ino
        sec=s.st_mtimespec.tv_sec; nano=s.st_mtimespec.tv_nsec
    }
    var identity:String {"\(dev)-\(ino)"}
}
struct Group:Identifiable {
    let id:String, files:[File]
    var rowID:URL {files[0].url}
    var extra:Int64 {files[0].size * Int64(files.count-1)}
}
final class Scan {
    let cancel = Progress(totalUnitCount:1)
    var moved=Set<URL>(), problem=""
    var skipped=0, count=0, processed=0
    var update:(String)->Void = {_ in}
    func hash(_ f:File, sample:Bool)->String? {
        guard File(f.url)==f, let h=try? FileHandle(forReadingFrom:f.url) else {skipped+=1;return nil}
        defer {try? h.close()}
        var sha=SHA256(), amount:Int64=0
        let cap=sample ? 65536 : 1048576
        let ptr=UnsafeMutableRawPointer.allocate(byteCount:cap,alignment:16)
        defer {ptr.deallocate()}
        while !cancel.isCancelled {
            let n=Darwin.read(h.fileDescriptor,ptr,cap)
            if n==0 {break}
            if n<0 {if errno==EINTR {continue};skipped+=1;return nil}
            autoreleasepool {sha.update(bufferPointer:UnsafeRawBufferPointer(start:ptr,count:n))}
            amount+=Int64(n)
            if sample {break}
        }
        if cancel.isCancelled {return nil}
        guard File(f.url)==f, amount==(sample ? min(f.size,65536) : f.size) else {skipped+=1;return nil}
        return sha.finalize().map{String(format:"%02x",$0)}.joined()
    }
    func run(_ roots:[URL],_ minimum:Int64)->[Group] {
        var seen=Set<String>(), sizes=[Int64:[File]](), groups=[Group]()
        let ignore:Set<String>=["node_modules","Library","anaconda3","venv","__pycache__","Pods","DerivedData","site-packages"]
        for root in roots {
            guard let it=fm.enumerator(at:root,includingPropertiesForKeys:[.isDirectoryKey,.isSymbolicLinkKey,.isPackageKey],options:[.skipsHiddenFiles,.skipsPackageDescendants],errorHandler:{_,_ in self.skipped+=1;return true}) else {skipped+=1;continue}
            for case let u as URL in it {
                if cancel.isCancelled {return []}
                guard let r=try? u.resourceValues(forKeys:[.isDirectoryKey,.isSymbolicLinkKey,.isPackageKey]) else {skipped+=1;continue}
                if r.isSymbolicLink==true {continue}
                if r.isDirectory==true {
                    if ignore.contains(u.lastPathComponent) || r.isPackage==true {it.skipDescendants()}
                    continue
                }
                guard let f=File(u) else {skipped+=1;continue}
                guard f.size>=minimum, seen.insert(f.identity).inserted else {continue}
                count+=1; sizes[f.size,default:[]].append(f)
                if count%250==0 {update("正在统计 · \(count) 个符合条件的文件")}
            }
        }
        let candidates=sizes.values.filter{$0.count>1}
        let total=candidates.reduce(0){$0+$1.count}
        update("正在核对内容 · \(total) 个候选文件")
        for batch in candidates {
            var sampled=[String:[File]]()
            for f in batch {
                if cancel.isCancelled {return []}
                if let key=autoreleasepool(invoking:{hash(f,sample:true)}) {sampled[key,default:[]].append(f)}
            }
            for list in sampled.values where list.count>1 {
                var exact=[String:[File]]()
                for f in list {
                    if cancel.isCancelled {return []}
                    if let key=autoreleasepool(invoking:{hash(f,sample:false)}) {exact[key,default:[]].append(f)}
                }
                for (key,files) in exact where files.count>1 {
                    let valid=files.filter{File($0.url)==$0}.sorted(by:newer)
                    if valid.count>1 {groups.append(Group(id:key,files:valid))}
                }
            }
            processed+=batch.count
            if processed%20<batch.count {update("正在核对内容 · \(processed) / \(total)")}
        }
        return groups.sorted{$0.extra>$1.extra}
    }
}
func report(_ groups:[Group])->Data {
    let rows=groups.map{g in ["sha256":g.id,"bytesPerFile":g.files[0].size,"paths":g.files.map{$0.url.path}] as [String:Any]}
    return (try? JSONSerialization.data(withJSONObject:rows,options:[.prettyPrinted,.withoutEscapingSlashes])) ?? Data()
}


func newer(_ a:File,_ b:File)->Bool {
    if a.sec != b.sec {return a.sec>b.sec}
    if a.nano != b.nano {return a.nano>b.nano}
    func suffix(_ f:File)->Bool {f.url.deletingPathExtension().lastPathComponent.range(of:#"(\s*[(（]\d+[)）]| 副本| copy)(\.\d+)?$"#,options:.regularExpression) != nil}
    if suffix(a) != suffix(b) {return !suffix(a)}
    return a.url.path<b.url.path
}
extension Scan {
    func clean(_ groups:[Group]) {
        guard !groups.isEmpty else {return}
        #if TESTING
        let dir=base.appendingPathComponent("logs")
        #else
        let dir=fm.homeDirectoryForCurrentUser.appendingPathComponent("Documents/寻重记录")
        #endif
        let log=dir.appendingPathComponent("清理-\(Int(Date().timeIntervalSince1970))-\(UUID().uuidString.prefix(6)).jsonl")
        do {
            try fm.createDirectory(at:dir,withIntermediateDirectories:true)
            try Data().write(to:log,options:.withoutOverwriting)
            let out=try FileHandle(forWritingTo:log)
            defer {try? out.close()}
            func record(_ kind:String,_ f:File,_ keep:File,_ key:String,_ to:String) throws {
                var data=try JSONSerialization.data(withJSONObject:["status":kind,"original":f.url.path,"kept":keep.url.path,"sha256":key,"trash":to])
                data.append(10)
                try out.write(contentsOf:data)
                try out.synchronize()
            }
            for (i,g) in groups.enumerated() {
                if cancel.isCancelled {break}
                update("复核并移到废纸篓 · \(i+1) / \(groups.count)")
                let keep=g.files[0]
                guard File(keep.url)==keep, hash(keep,sample:false)==g.id else {continue}
                for f in g.files.dropFirst() {
                    if cancel.isCancelled {break}
                    guard File(f.url)==f,hash(f,sample:false)==g.id,File(keep.url)==keep,File(f.url)==f,!cancel.isCancelled else {continue}
                    try record("planned",f,keep,g.id,"")
                    var to:NSURL?
                    do {
                        #if TESTING
                        let dest=base.appendingPathComponent(UUID().uuidString)
                        try fm.moveItem(at:f.url,to:dest)
                        to=dest as NSURL
                        #else
                        try fm.trashItem(at:f.url,resultingItemURL:&to)
                        #endif
                    } catch {continue}
                    moved.insert(f.url)
                    try record("moved",f,keep,g.id,to?.path ?? "")
                }
            }
        } catch {problem=error.localizedDescription}
    }
}

#if !TESTING
@main struct Lens: App {
    init() {
        let args=CommandLine.arguments
        if args.count>3 && args[1]=="--scan" {
            let job=Scan()
            let groups=job.run(args.dropFirst(3).map{URL(fileURLWithPath:$0)},Int64(args[2]) ?? 1)
            print(job.count,job.skipped,groups.count,groups.reduce(0){$0+$1.extra})
            FileHandle.standardError.write(report(groups))
            exit(0)
        }
    }
    var body:some Scene {WindowGroup("寻重"){MainView()}.defaultSize(width:940,height:645)}
}
#endif
func splitGroups(_ all:[Group], cross:Bool)->[Group] {
    var rows=[Group]()
    for g in all {
        let folders=Dictionary(grouping:g.files){$0.url.deletingLastPathComponent().standardizedFileURL}
        if cross {
            if folders.count>1 {rows.append(g)}
        } else {
            for files in folders.values where files.count>1 {
                rows.append(Group(id:g.id,files:files.sorted(by:newer)))
            }
        }
    }
    return rows.sorted{$0.extra == $1.extra ? $0.files[0].url.path < $1.files[0].url.path : $0.extra > $1.extra}
}
func manualPlan(_ group:Group, _ marked:Set<URL>)->[Group] {
    let targets=group.files.filter{marked.contains($0.url)}
    guard !targets.isEmpty,let keep=group.files.first(where:{!marked.contains($0.url)}) else {return []}
    return [Group(id:group.id,files:[keep]+targets)]
}
func remaining(_ all:[Group],_ moved:Set<URL>)->[Group] {
    all.compactMap {g in
        let files=g.files.filter{!moved.contains($0.url)}
        return files.count>1 ? Group(id:g.id,files:files) : nil
    }
}
struct MainView:View {
    @State var roots=[URL]()
    @State var asking=false
    @State var cross=false
    @State var marked=Set<URL>()
    @State var pending=[Group]()
    @State var localRows=[Group]()
    @State var across=[Group]()
    var active:Group? {filtered.first{$0.files[0].url==selected}}
    var plan:[Group] {
        if !cross {return filtered}
        guard let g=active else {return []}
        return manualPlan(g,marked)
    }
    func refresh(_ groups:[Group]){
        results=groups;localRows=splitGroups(groups,cross:false);across=splitGroups(groups,cross:true)
        if localRows.isEmpty {cross=true} else if across.isEmpty {cross=false}
        marked=[];pending=[];selected=filtered.first?.files.first?.url
    }
    func clean(){
        let job=Scan(), groups=pending
        guard !groups.isEmpty else {return}
        let expected=groups.reduce(0){$0+$1.files.count-1}
        task=job;running=true;completed=false;status="开始复核…"
        job.update={s in DispatchQueue.main.async{status=s}}
        DispatchQueue.global(qos:.utility).async {
            job.clean(groups)
            DispatchQueue.main.async{
                refresh(remaining(results,job.moved));running=false;completed=true
                status="已移到废纸篓 \(job.moved.count) 个 · 未移动 \(expected-job.moved.count) 个 " + job.problem
            }
        }
    }
    @State var minimum:Int64=1
    @State var running=false; @State var completed=false
    @State var status="就绪"; @State var query=""
    @State var task=Scan()
    @State var results=[Group]()
    @State var selected:URL?
    var filtered:[Group] {query.isEmpty ? (cross ? across : localRows) : (cross ? across : localRows).filter{$0.files.contains{$0.url.path.localizedCaseInsensitiveContains(query)}}}
    func start(){
        let job=Scan(), folders=roots, limit=minimum
        marked=[];pending=[];localRows=[];across=[];cross=false;task=job; running=true; completed=false; results=[]; selected=nil; query="";status="正在遍历文件夹…"
        job.update={s in DispatchQueue.main.async{status=s}}
        DispatchQueue.global(qos:.utility).async {
            let groups=job.run(folders,limit)
            DispatchQueue.main.async{
                running=false
                if job.cancel.isCancelled {status="已停止";return}
                refresh(groups);completed=true
                status="已检查 \(job.count) 个文件 · 跳过或无法读取 \(job.skipped) 项"
            }
        }
    }
    func choose(){
        let p=NSOpenPanel();p.canChooseDirectories=true;p.canChooseFiles=false;p.allowsMultipleSelection=true
        if p.runModal() == .OK {roots=p.urls;results=[];completed=false;status="就绪"}
    }
    func save(){
        let p=NSSavePanel();p.nameFieldStringValue="寻重报告.json";p.allowedContentTypes=[.json]
        if p.runModal() == .OK,let u=p.url {
            do {try report(results).write(to:u,options:.atomic)} catch {status=error.localizedDescription}
        }
    }
    var controls:some View {
        HStack(spacing:14) {
            Image(systemName:"doc.on.doc.fill").font(.title).foregroundStyle(.teal)
            Text("寻重").font(.title2.bold())
            Divider().frame(height:24)
            Button("选择文件夹…",action:choose).disabled(running)
            Text(roots.map{$0.lastPathComponent}.joined(separator:"、")).lineLimit(1).help(roots.map{$0.path}.joined(separator:"\n"))
            Spacer()
            Picker("最小文件",selection:$minimum){
                Text("全部非空").tag(Int64(1))
                Text("1 MiB").tag(Int64(1048576))
                Text("10 MiB").tag(Int64(10485760))
                Text("100 MiB").tag(Int64(104857600))
            }.fixedSize().disabled(running).onChange(of:minimum){ completed=false;results=[];status="就绪"}
            Button(running ? "停止" : "开始扫描"){if running {task.cancel.cancel()} else {start()}}.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(roots.isEmpty)
        }.padding(18)
    }
    var entries:some View {
        HSplitView {
            VStack {
                TextField("搜索文件名或路径",text:$query).textFieldStyle(.roundedBorder).padding(10)
                List(filtered,id:\.rowID,selection:$selected){ g in
                    VStack(alignment:.leading,spacing:5){
                        Text(g.files[0].url.lastPathComponent).lineLimit(1).truncationMode(.middle)
                        Text(cross ? "\(g.files.count) 份 · 需判断" : "\(g.files.count) 份 · 可移走 \(bytes(g.extra))").font(.caption).foregroundStyle(.secondary)
                    }.padding(.vertical,5).tag(g.rowID)
                }
            }.frame(minWidth:240,idealWidth:300)
            if let g=active {
                ScrollView {
                    VStack(alignment:.leading,spacing:16){
                        Text("内容相同 · 每份 \(bytes(g.files[0].size))").font(.headline)
                        ForEach(g.files,id:\.url){f in
                            VStack(alignment:.leading,spacing:6){
                                HStack{
                                    if cross {
                                        Toggle("移走",isOn:Binding(get:{marked.contains(f.url)},set:{on in
                                            if on {marked.insert(f.url)} else {marked.remove(f.url)}
                                        })).toggleStyle(.checkbox).fixedSize()
                                        .disabled(!marked.contains(f.url) && marked.count>=g.files.count-1)
                                    } else {
                                        Text(f==g.files.first ? "保留最新" : "移走").font(.caption.bold()).foregroundStyle(f==g.files.first ? Color.teal : Color.secondary)
                                    }
                                    Text(f.url.lastPathComponent).bold().lineLimit(2)
                                    Spacer()
                                    Button("显示"){NSWorkspace.shared.activateFileViewerSelecting([f.url])}
                                }
                                Text(f.url.deletingLastPathComponent().path).textSelection(.enabled).foregroundStyle(.secondary)
                                Text("修改于 "+Date(timeIntervalSince1970:Double(f.sec)).formatted()).font(.caption)
                            }.padding(14).background(.quaternary.opacity(0.5),in:RoundedRectangle(cornerRadius:10))
                        }
                        Text("SHA-256  "+g.id).font(.system(.caption,design:.monospaced)).textSelection(.enabled)
                    }.padding(20)
                }.frame(minWidth:380,maxWidth:.infinity)
            } else {Text("请选择一组文件").frame(minWidth:380,maxWidth:.infinity,maxHeight:.infinity)}
        }
    }
    var body:some View {
        VStack(spacing:0){
            controls
            Divider()
            if completed && !results.isEmpty {
                HStack{
                    Picker("范围",selection:$cross){
                        Text("同文件夹 \(localRows.count)").tag(false)
                        Text("跨文件夹 \(across.count)").tag(true)
                    }.labelsHidden().pickerStyle(.segmented).frame(width:295)
                    .onChange(of:cross){marked=[];query="";selected=filtered.first?.rowID}
                    Spacer()
                    Button("导出报告…",action:save)
                    Button(cross ? "移走本组勾选项（\(marked.count)）" : "清理列表中的同目录副本"){
                        pending=plan;asking = !pending.isEmpty
                    }.buttonStyle(.borderedProminent).disabled(plan.isEmpty)
                }.padding(14)
                Text(cross ? "默认全部保留。仅移走本组勾选的文件，至少保留一份。切换组会清空勾选。" : "每个直接父文件夹各留最新一份。搜索后仅处理左侧列表中的组。")
                    .frame(maxWidth:.infinity,alignment:.leading).padding(.horizontal,16).padding(.bottom,12)
                Divider()
                entries.onChange(of:selected){marked=[]}
                    .onChange(of:query){marked=[];selected=filtered.first?.rowID}
            } else {
                VStack(spacing:16){
                    if running {ProgressView()} else {Image(systemName:"doc.text.magnifyingglass").font(.system(size:50)).foregroundStyle(.teal)}
                    Text(running ? status : completed ? "没有待处理的重复组" : "选择文件夹，查找重复文件").font(.title2.bold())
                    Text("同文件夹按修改时间保留最新，跨文件夹由你逐组选择。")
                    Text("跳过隐藏项、应用包、常见开发依赖、云端占位文件和重复硬链接。").foregroundStyle(.secondary)
                }.frame(maxWidth:.infinity,maxHeight:.infinity)
            }
            Divider()
            HStack{Text(status);Spacer();Button("清理记录"){NSWorkspace.shared.open(fm.homeDirectoryForCurrentUser.appendingPathComponent("Documents/寻重记录"))}.disabled(!fm.fileExists(atPath:fm.homeDirectoryForCurrentUser.appendingPathComponent("Documents/寻重记录").path))}.font(.caption).foregroundStyle(.secondary).padding(12)
        }.frame(minWidth:865,minHeight:490)
        .alert(cross ? "移走本组手动勾选的文件？" : "每个文件夹各保留最新的一份？",isPresented:$asking){
            Button("移到废纸篓",role:.destructive){clean()}
            Button("先查看结果",role:.cancel){}
        } message:{
            Text("将移到废纸篓 \(pending.reduce(0){$0+$1.files.count-1}) 个文件，逻辑大小 \(bytes(pending.reduce(0){$0+$1.extra}))。\n" + (cross ? "未勾选的文件全部保留。移动可能影响项目和云同步。" : "仅处理列表中的 \(pending.count) 组。修改时间相同优先保留无编号文件。其他文件夹的单份文件不受影响。"))
        }
    }
}


