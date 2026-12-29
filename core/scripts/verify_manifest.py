#!/usr/bin/env python3
"""OpenWrt-Add 包清单闸门

对比"计划编译的包"与"实际产出的 apk"，只回答一个问题：这份 feed 能不能发布。

- 个别插件没产出：只告警、照常发布——一个插件编译不过不该阻塞其它插件的更新；
- 缓存里还有该包上一次成功产物时顺手回填，避免失败的插件从 feed 里消失；
- allowlist(core/assets/build-allow-missing.conf) 内的缺失不告警；
- 无有效当前产物时拒绝发布；已命中指纹的包属于当前产物，故障回填则不算。
"""
import argparse
import os
import pathlib
import shutil
import sys

from incremental_build import find_apks_for_pkg, is_valid_apk, load_manifest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--expected', required=True, help='计划编译的包清单')
    ap.add_argument('--apk-dir', required=True, help='实际产出的 apk 目录')
    ap.add_argument('--allow-missing', default='core/assets/build-allow-missing.conf',
                    help='允许缺失的包清单（每行一个包名）')
    ap.add_argument('--fallback-dir', default='',
                    help='上一次成功产物的缓存目录；本次没编译出来的包用它顶替，feed 不掉包')
    args = ap.parse_args()

    expected = load_manifest(pathlib.Path(args.expected))
    if not expected:
        print(f'::error::预期包清单为空或缺失: {args.expected}')
        print('::error::（容器内 defconfig 阶段未生成清单，说明编译提前崩了）')
        return 1

    allowed = load_manifest(pathlib.Path(args.allow_missing))
    apk_dir = pathlib.Path(args.apk_dir)
    apk_dir.mkdir(parents=True, exist_ok=True)
    invalid = [p.name for p in apk_dir.glob("*.apk") if not is_valid_apk(p)]
    if invalid:
        print("::error::无效 APK:", ", ".join(sorted(invalid)))
        return 1
    current = {p for p in expected if find_apks_for_pkg(apk_dir, p)}
    if not current:
        print("::error::预期包一个都没有产出，拒绝只发布历史版本")
        return 1

    fallback_dir = pathlib.Path(args.fallback_dir) if args.fallback_dir else None
    if fallback_dir is not None and not fallback_dir.is_dir():
        fallback_dir = None

    tolerated, carried, blocking = [], [], []
    for pkg in sorted(expected - current):
        found = find_apks_for_pkg(fallback_dir, pkg) if fallback_dir is not None else []
        fallback = max(found, key=lambda f: (f.stat().st_mtime, f.name)) if found else None
        if pkg in allowed:
            tolerated.append(pkg)
        elif fallback is not None:
            dst = apk_dir / fallback.name
            if not dst.exists():
                shutil.copy2(fallback, dst)
            carried.append(f'{pkg} {fallback.name}')
        else:
            blocking.append(pkg)

    print(f'预期包数: {len(expected)}    产出: {len(current)}    '
          f'顶替: {len(carried)}    未产出: {len(blocking)}')
    if tolerated:
        print('allowlist 内缺失（忽略）: ' + ', '.join(tolerated))
    if carried:
        print('本次没编译出来、已用上一版产物顶替:')
        for item in carried:
            print('  ~ ' + item)
        print(f'::warning::以下 {len(carried)} 个插件本次编译失败，已用上一版 apk 顶替: '
              + ', '.join(item.split(' ', 1)[0] for item in carried))
    if blocking:
        print('')
        print(f'::warning::以下 {len(blocking)} 个插件本次未产出 apk（不阻塞其它插件更新）:')
        for p in blocking:
            print('  - ' + p)

    status = "降级发布" if carried or blocking else "正常发布"
    summary = f"{status}：当前 {len(current)}，回填 {len(carried)}，缺失 {len(blocking)}，豁免 {len(tolerated)}"
    print(summary)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            print(summary, file=out)
            for pkg in carried + blocking:
                print(f"- {pkg}", file=out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
