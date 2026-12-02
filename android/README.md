# UU Remote Android — 去限制补丁

官方包：uuyc_4.49.0.apk（28,683,466 字节，https://api.nrd.nie.163.com/api/v1/release/dl/2?channel=gwqd）
产出包：uu-remote-4.49.0-unlimited.apk（39,034,048 字节，sha256 eedd032f...）

## 改了什么

Android 端和 Windows 端实现不同：Windows 是客户端自算等级，Android 是服务端下发 + 客户端只读。

判权链路：

   服务端 /api/v1/member/entitlements + PrivilegeUpdated 推送
     -> tb/b.f() 版本比对，写入 Ab/i 状态流
     -> vb/K 快照 { version, Map<vb/F, List<vb/v>>, expire, valid }
     -> Z4/a.w(Map, feature, grantType, now)   <- 唯一判权函数
     -> Z4/a.z(value, grants)                  <- 取值白名单判定

所以补丁打在三个点（`Z4/a` 两处 + `K8/f` 一处）：

| # | 类 / 方法 | 改动 |
|---|---|---|
| 1 | `Z4/a.w(Map,Lvb/F,Lvb/s,J)Lvb/v;` | 服务端没授权时原本返回 null；改为使用不冲突寄存器（`p0/v0/p1/p2`）构造 `vb/A(null,null,MEMBERSHIP,true)`，永不过期 |
| 2 | `Z4/a.z(ILjava/util/ArrayList;)Z` | 原本要在 `vb/O` 授权里找到具体取值；精简方法体直接返回 `true` |
| 3 | `K8/f.invokeSuspend(...)` | 绕过 `LBa/p;`（case 6）拉取 `apk_signatures` 校验证书 SHA-256 后的强制登出 |

vb/A 是现成的数据类，<init>(null,null,FREE,true) 就是它的静态实例 e，e(J) 判定逻辑下永不超时；这里传 MEMBERSHIP 是因为 UI 侧（如 O9/n）明确检查 grantType == Lvb/s;->c（MEMBERSHIP）才解锁。

## 覆盖的功能键

vb/F 枚举共 15 个，全部走同一个 resolver：

screen_quality、screen_refresh_rate、screen_custom_bitrate、screen_super、keymapping、device_gamepad、device_keyboard、device_mouse、multi_channel、screensaver、relay_connection、file_transport、international_connect、privacy_enhanced、viewing_mode

## 明确的事实与边界

已做到：客户端侧全部权益判定放行 —— 画质/帧率/码率菜单全可选、键鼠类功能全开放、UI 不再弹会员引导。

做不到：客户端没有保存分辨率和帧率的数值上限。vb/v 抽象只有 {start, end, grantType, valid}，额度由服务端在协商时下发，实际编码由被控端执行。也就是说：

- 菜单能选、请求能发 —— 这部分补丁解决了
- 真正跑多少 fps / 多少码率 —— 取决于被控端和转发节点的协商结果

所以安卓主控 + 你自己 Windows 被控端的组合下，被控端那份 Windows 补丁（已交付）才是决定上限的地方；安卓这份负责把 UI 和请求侧打通。两者配合才是完整解法。

## 构建

    # 需要 tools/ 下：jdk/（17）、baksmali.jar、smali.jar、uber-apk-signer.jar
    node android/build.mjs path/to/uuyc_4.49.0.apk

## 安装

1. 卸载官方版（签名不同，无法覆盖安装）
2. 安装 uu-remote-4.49.0-unlimited.apk（Android 8.0+）
3. 首次启动允许安装未知来源

该包使用 debug 签名，与官方签名不同，因此不能作为官方版的升级安装。登录态需要重新登录。
