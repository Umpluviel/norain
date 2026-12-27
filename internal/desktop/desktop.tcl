package require Tk 8.6
wm withdraw .
fconfigure stdin -encoding utf-8 -translation lf
fconfigure stdout -encoding utf-8 -translation lf -buffering line
fconfigure stderr -encoding utf-8 -translation lf
proc parseFrame {line} {
    set fields {}
    foreach v [split $line "\t"] {
        lappend fields [encoding convertfrom utf-8 [binary decode base64 $v]]
    }
    return $fields
}
if {[gets stdin line] < 0} {exit 1}
lassign [parseFrame $line] home locator port endpoint listen allow protocol config modes outboundInterface interfaceLabels interfaceNames
set lastAction ""
set busy 0
set owned 0
set closing 0
set history {}
set lastHome ""
set lastMode ""
set detail ""
set notice "正在读取本地状态…"
proc submit {action} {
    global busy home locator port endpoint listen allow protocol config notice closing outboundInterface lastAction
    if {$busy} {return}
    if {$action in {save remove}} {
        if {[tk_messageBox -icon question -type yesno -default no -message "确认更新静态节点列表？保存会替换同名节点。"] ne "yes"} {return}
    }
    set fields {}
    foreach v [list $action $home $locator $port $endpoint $listen $allow $protocol $config $outboundInterface] {
        lappend fields [binary encode base64 -maxlen 0 [encoding convertto utf-8 $v]]
    }
    set busy 1
    set lastAction $action
    if {$action ne "refresh"} {set notice "正在处理…"}
    .left.home configure -state disabled
    .traffic.mode configure -state disabled
    puts stdout [join $fields "\t"]
}
proc quit {} {
    global owned closing busy
    if {$closing} {return}
    if {$owned && [tk_messageBox -type yesno -default no -message "停止本窗口启动的服务并退出？其他进程将继续运行。"] ne "yes"} {return}
    set closing 1
    if {!$busy} {submit exit; destroy .}
}
proc tick {} {
    if {!$::busy} {submit refresh}
    after 2000 tick
}
proc receive {} {
    global node forward carrier up down detail notice owned busy closing history
    if {[gets stdin line]<0} {
        if {[eof stdin]} {destroy .}
        return
    }
    lassign [parseFrame $line] node forward actual sent received detail notice owned a b mode ::summary
    if {$mode ne $::lastMode || $::home ne $::lastHome || $a < 0} {set history {}}
    set ::lastHome $::home
    set ::lastMode $mode
    .traffic.mode current [lsearch -exact {both client exit} $mode]
    .traffic.mode configure -state readonly
    set busy 0
    if {$::lastAction eq "publicConnect" && [string match "公网连接成功*" $notice]} {
        set ::endpoint [lindex [split $::locator @] 0]
        set ::allow public
    }
    if {$closing} {submit exit; destroy .; return}
    if {!$owned} {.left.home configure -state normal}
    .left.adapter configure -state [expr {$owned ? "disabled" : "readonly"}]
    set carrier "实际承载   $actual"
    set up "↑  $sent"
    set down "↓  $received"
    set notice "[clock format [clock seconds] -format %H:%M:%S]    $notice"
    .left.list delete 0 end
    foreach item [split $detail "\n"] {.left.list insert end $item}
    lappend history [list $a $b]
    set history [lrange $history end-29 end]
    set scale 1
    foreach pair $history {set scale [expr {max($scale,[lindex $pair 0],[lindex $pair 1])}]}
    .stats.graph delete all
    foreach y {5 30 55} {.stats.graph create line 0 $y 250 $y -fill #dde5ea}
    foreach k {0 1} colour {#2961b3 #009778} {
        set points {}
        set x [expr {245-8*[llength $history]}]
        foreach pair $history {
            incr x 8
            set val [lindex $pair $k]
            if {$val<0} {set points {};continue}
            lappend points $x [expr {55-50.0*$val/$scale}]
        }
        if {[llength $points]>2} {.stats.graph create line $points -fill $colour -width 2}
    }
}
wm title . "Norain  /  桌面客户端"
wm protocol . WM_DELETE_WINDOW quit
. configure -background white
ttk::style configure TFrame -background white
ttk::style configure TLabel -background white -foreground #294259
ttk::style configure Head.TLabel -foreground #076b74 -font {TkDefaultFont 13 bold}
ttk::style configure TButton -padding {8 5}
label .title -anchor w -text "Norain     /     桌面客户端" -background #192542 -foreground white -font {TkDefaultFont 17 bold} -padx 24 -pady 12
label .sub -anchor w -text "只管理本窗口启动的服务，不更改系统代理、DNS 或默认路由" -background #192542 -foreground #93ddf4 -padx 24 -pady 5
grid .title -row 0 -column 0 -columnspan 2 -sticky ew
grid .sub -row 1 -column 0 -columnspan 2 -sticky ew
ttk::frame .stats
grid .stats -row 2 -column 0 -columnspan 2 -sticky ew -padx 22 -pady 10
ttk::label .stats.node -textvariable node -wraplength 355
ttk::label .stats.forward -textvariable forward -wraplength 310
ttk::label .stats.carrier -textvariable carrier
ttk::label .stats.up -textvariable up -foreground #2961b3
ttk::label .stats.down -textvariable down -foreground #009778
canvas .stats.graph -width 250 -height 60 -background white -highlightthickness 0
grid .stats.node -row 0 -column 0 -rowspan 2 -sticky w
grid .stats.forward -row 0 -column 1 -rowspan 2 -sticky w
grid .stats.carrier -row 2 -column 1 -sticky w
grid .stats.up -row 0 -column 2
grid .stats.down -row 0 -column 3
grid .stats.graph -row 1 -column 2 -columnspan 2 -rowspan 2
grid columnconfigure .stats {0 1} -weight 1
foreach side {left right} title {节点管理 代理与网络设置} col {0 1} {
    set p .$side
    ttk::frame $p
    grid $p -row 3 -column $col -sticky nsew -padx 20
    ttk::label $p.head -text $title -style Head.TLabel
    grid $p.head -column 0 -row 0 -columnspan 4 -sticky w -pady 4
    grid columnconfigure $p {0 1 2 3} -weight 1 -uniform cols
}
proc field {p key title row col span} {
    ttk::label $p.lbl$key -text $title
    grid $p.lbl$key -row $row -column $col -columnspan $span -padx 3 -pady 4 -sticky w
    if {$key eq "protocol"} {
        ttk::combobox $p.$key -textvariable $key -values [split $::modes "\n"] -state readonly
    } else {
        ttk::entry $p.$key -textvariable $key -width 10
    }
    grid $p.$key -row [expr {$row+1}] -column $col -columnspan $span -padx 3 -pady 2 -sticky ew
}
proc action {p key title row col {span 1}} {
    ttk::button $p.$key -text $title -command [list submit $key]
    grid $p.$key -row $row -column $col -columnspan $span -sticky ew -padx 3 -pady 7
}
field .left home 节点身份目录 1 0 3
ttk::button .left.browse -text "选择目录" -command {set p [tk_chooseDirectory -mustexist true]; if {$p ne "" && !$owned && !$busy} {set home $p;submit refresh}}
grid .left.browse -row 2 -column 3
field .left locator "服务器或节点   设备名@主机:端口" 3 0 3
field .left port "端口 (0 自动)" 3 3 1
action .left connect 组网注册 5 0
action .left start 启动节点 5 1
action .left probe 测延迟 5 2
action .left disconnect 断开 5 3
ttk::combobox .left.adapter -values [split $interfaceLabels "\n"] -state readonly -width 28
.left.adapter current [lsearch -exact [split $interfaceNames "\n"] $outboundInterface]
bind .left.adapter <<ComboboxSelected>> {set ::outboundInterface [lindex [split $::interfaceNames "\n"] [.left.adapter current]]}
grid .left.adapter -row 6 -column 0 -columnspan 3 -sticky ew -padx 3
action .left publicConnect 公网连接 6 3
action .left save 保存节点 7 0
action .left remove 移除节点 7 1
action .left peers 查看节点 7 2 2
listbox .left.list -height 5 -width 35 -exportselection 0
grid .left.list -row 8 -column 0 -columnspan 4 -rowspan 3 -sticky nsew -padx 3
bind .left.list <<ListboxSelect>> {set i [.left.list curselection];if {$i ne "" && $i>0} {set locator [.left.list get $i];if {[string match "NRP *" $protocol]} {set endpoint [lindex [split $locator @] 0]}}}
field .right endpoint 出口设备或上游地址 1 0 3
field .right listen 本机端口 1 3 1
field .right protocol 传输协议 3 0 4
field .right allow "允许的目标   主机:端口，多个目标用英文逗号分隔" 5 0 4
field .right config "NRP 分流配置文件（可选）" 7 0 3
ttk::button .right.browse -text "选择文件" -command {set p [tk_getOpenFile];if {$p ne ""} {set config $p}}
grid .right.browse -row 8 -column 3
ttk::label .right.hint -text "入口限 127.0.0.1，出口授权与允许列表同时生效。"
grid .right.hint -row 9 -column 0 -columnspan 4 -pady 7 -sticky w
action .right plan 预览设置 10 0
action .right proxy 应用并启动 10 1 2
action .right stopProxy 停止代理 10 3
ttk::frame .traffic
grid .traffic -row 4 -column 0 -columnspan 2 -sticky ew -padx 22 -pady 8
ttk::combobox .traffic.mode -values {两端 客户端 出口} -width 10 -state readonly
.traffic.mode current 0
bind .traffic.mode <<ComboboxSelected>> {submit "mode:[lindex {both client exit} [.traffic.mode current]]"}
ttk::label .traffic.summary -textvariable summary -wraplength 700
grid .traffic.mode -row 0 -column 0 -sticky w
grid .traffic.summary -row 0 -column 1 -sticky w -padx 12
ttk::label .traffic.hint -text "按本次运行成功写入的字节计量。撤权或断流时两端可能不同，不代表应用已收到。曲线仅显示本窗口代理速率。" -wraplength 820
grid .traffic.hint -row 1 -column 0 -columnspan 2 -sticky w -pady 3
ttk::label .notice -textvariable notice -wraplength 700
grid .notice -row 5 -column 0 -columnspan 2 -sticky w -padx 24 -pady 15
ttk::button .refresh -text "刷新" -command {submit refresh}
grid .refresh -row 5 -column 1 -sticky e -padx 23
grid columnconfigure . {0 1} -weight 1 -uniform main
grid rowconfigure . 3 -weight 1
update idletasks
wm minsize . [winfo reqwidth .] [winfo reqheight .]
wm deiconify .
fconfigure stdin -blocking 0
fileevent stdin readable receive
tick

