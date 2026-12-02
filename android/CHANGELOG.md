
---

## 修订记录

### r2 — 修复闪退（dex 版本降级）

第一版打开即闪退，原因不是签名校验，是 dex 格式版本被降级：

    原始 classes.dex   6465 780a 3033 38  -> dex.038
    r1 产出的 dex      6465 780a 3033 35  -> dex.035

Android 8.0+ 会按 dex 头里的版本号选择校验器；声明 035 却包含 038 才允许的结构时，ART 在类加载阶段直接 abort，表现就是点图标闪退。

原因：baksmali/smali 2.5.2 不支持 038，回编译只会写 035。改用 3.0.10 后还需显式指定 --api：

| --api | 产物 |
|---|---|
| 15（默认） | dex.035 |
| 26 / 27 | dex.038 |
| 28 以上 | dex.039 |

构建命令已固化：smali3.jar a --api 26 <smaliDir> -o classes.dex

r2 校验：dex.038 与原版一致，两处补丁各命中 1 次，zipalign + v2/v3 签名通过。

---

### r3 — 修复真正导致启动即闪退的寄存器冲突（`VerifyError`）及在线签名校验

#### 根因 1（致命启动闪退）：`Z4/a.w` Dalvik 寄存器别名冲突

`Z4/a.w(Ljava/util/Map;Lvb/F;Lvb/s;J)Lvb/v;` 声明了 `.registers 6`，参数共占用 5 个寄存器（`p0=r1`, `p1=r2`, `p2=r3`, `p3/p4=r4/r5` 因为 `J` 占两个槽），本地寄存器只有 `v0=r0`。

r1/r2 补丁在 `.registers 6` 下写了 `v1/v2/v3`，导致 `v1` 映射到 `r1`（即 `p0`）：

    new-instance p0, Lvb/A;   # r1 = UninitializedReference(Lvb/A)
    const/4 v0, 0x0           # r0 = 0
    const/4 v1, 0x0           # r1 = 0  <-- 覆盖了刚分配的 p0！
    ...
    invoke-direct {p0, ...}   # 对 0 调用 <init> -> ART 字节码校验直接抛 VerifyError

`Z4/a` 在应用启动阶段（ARouter 初始化）就会被加载，因此一打开立即闪退。

修复：改用 4 个互不冲突的物理寄存器 `p0 (r1)`、`v0 (r0)`、`p1 (r2)`、`p2 (r3)`，并将两个 `null` 参数共用 `v0`：

    new-instance p0, Lvb/A;
    const/4 v0, 0x0
    sget-object p1, Lvb/s;->c:Lvb/s;
    const/4 p2, 0x1
    invoke-direct {p0, v0, v0, p1, p2}, Lvb/A;-><init>(Ljava/lang/Long;Ljava/lang/Long;Lvb/s;Z)V

#### 根因 2（登录后被踢出）：`K8/f` + `Ba/p`（case 6）在线签名白名单校验

`K8/f` 会调用 `LBa/p;`（case 6）从服务端拉取 `apk_signatures` 白名单并核对当前 APK 证书 SHA-256；重签名后返回 `false`，1 秒后强制登出并跳转。

修复：在 `K8/f.invokeSuspend` 判断 `Boolean.booleanValue()` 后强制 `const/4 p1, 0x1`，保持协程状态机完整的同时放行校验。

#### 其余工程修正

- `Z4/a.z` 清理 `return v0` 后不可达的死代码（精简为 `.registers 3`）。
- 仓库内置 `android/apkreplace.mjs`，修正 ZIP 中央目录 `intAttr`/`extAttr` 写入错位，恢复 `classes.dex` 原始 Deflate 压缩（包体从 35.5 MB 回到 ~28.7 MB），并剔除旧 `META-INF` 签名文件与失效的 `assets/dexopt/baseline.prof*`。
- `android/build.mjs` 兼容 Windows/Linux 换行符与跨平台 JDK，并内置构建后反汇编校验（断言无寄存器覆盖）与签名验证。
- 新增 `.github/workflows/android.yml`，提交即在 GitHub Actions 云端自动构建、校验并产出 APK。

