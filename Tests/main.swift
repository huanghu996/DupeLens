import Foundation
let base=URL(fileURLWithPath:"/private/tmp",isDirectory:true).appendingPathComponent(UUID().uuidString)
let root=base.appendingPathComponent("root")
for name in ["A","A/sub","B","C"] {try fm.createDirectory(at:root.appendingPathComponent(name),withIntermediateDirectories:true)}
func put(_ name:String,_ date:Int) throws ->URL {
 let u=root.appendingPathComponent(name)
 try Data("same".utf8).write(to:u)
 try fm.setAttributes([.modificationDate:Date(timeIntervalSince1970:Double(date))],ofItemAtPath:u.path)
 return u
}
let a=try put("A/old",100), aa=try put("A/new",200), aaa=try put("A/older",50), b=try put("B/doc",300), bb=try put("B/doc (1)",300), c=try put("C/only",10), d=try put("A/sub/only",20)
let g=Scan().run([root],1)
let local=splitGroups(g,cross:false)
precondition(g.count==1 && local.count==2 && splitGroups(g,cross:true).count==1)
let one=Scan();one.clean(local)
precondition(one.moved==Set([a,aaa,bb]))
let rem=remaining(g,one.moved)
precondition(splitGroups(rem,cross:false).isEmpty && Set(rem[0].files.map{$0.url})==Set([aa,b,c,d]))
precondition(manualPlan(rem[0],[]).isEmpty && manualPlan(rem[0],[aa,b,c,d]).isEmpty)
let two=Scan();two.clean(manualPlan(rem[0],[b]))
precondition(two.moved==Set([b]))
let three=Scan();let plan=manualPlan(rem[0],[c]);try Data("new content".utf8).write(to:c);three.clean(plan)
precondition(three.moved.isEmpty)
try fm.removeItem(at:base)
print("PASS")
