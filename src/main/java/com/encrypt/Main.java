package com.encrypt;

import java.io.Console;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

/**
 * 命令行入口。
 *
 * 用法：
 *   java -jar folder-encryptor.jar encrypt <源目录> <加密输出目录> [密码] [--exclude 目录名1,目录名2,...]
 *   java -jar folder-encryptor.jar decrypt <加密目录> <解密输出目录> [密码]
 *
 * 示例：
 *   java -jar folder-encryptor.jar encrypt ./forge_sdd_code0 ./forge_sdd_encrypted
 *   java -jar folder-encryptor.jar encrypt ./forge_sdd_code0 ./forge_sdd_encrypted mypass --exclude .git,.idea,node_modules
 *   java -jar folder-encryptor.jar decrypt ./forge_sdd_encrypted ./forge_sdd_restored
 *
 * 默认排除目录：.git, .idea（不加密、不还原）
 */
public class Main {

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            printUsage();
            System.exit(1);
        }

        String mode      = args[0].toLowerCase();
        Path   sourceDir = Paths.get(args[1]).toAbsolutePath();
        Path   targetDir = Paths.get(args[2]).toAbsolutePath();

        // ── 解析可选参数 ──────────────────────────────────────
        char[]      password     = null;
        Set<String> excludeDirs  = new LinkedHashSet<>(FolderEncryptor.DEFAULT_EXCLUDE_DIRS);
        Set<String> excludeFiles = new LinkedHashSet<>(FolderEncryptor.DEFAULT_EXCLUDE_FILES);

        for (int i = 3; i < args.length; i++) {
            if ("--exclude".equals(args[i]) && i + 1 < args.length) {
                // --exclude .git,.idea,node_modules
                excludeDirs.clear();
                for (String name : args[++i].split(",")) {
                    String trimmed = name.trim();
                    if (!trimmed.isEmpty()) excludeDirs.add(trimmed);
                }
            } else if ("--exclude-files".equals(args[i]) && i + 1 < args.length) {
                // --exclude-files .DS_Store,Thumbs.db
                excludeFiles.clear();
                for (String name : args[++i].split(",")) {
                    String trimmed = name.trim();
                    if (!trimmed.isEmpty()) excludeFiles.add(trimmed);
                }
            } else if ("--no-exclude".equals(args[i])) {
                // 完全不排除任何目录和文件
                excludeDirs.clear();
                excludeFiles.clear();
            } else if (password == null) {
                // 第一个非 -- 参数视为密码
                password = args[i].toCharArray();
            }
        }

        if (password == null) {
            password = readPasswordInteractive(mode);
        }

        // ── 执行 ──────────────────────────────────────────────
        System.out.println("====================================");

        if ("encrypt".equals(mode)) {
            System.out.printf(">> 加密模式%n  源目录   : %s%n  输出目录 : %s%n", sourceDir, targetDir);
            if (!excludeDirs.isEmpty())  System.out.printf("  排除目录 : %s%n", excludeDirs);
            if (!excludeFiles.isEmpty()) System.out.printf("  排除文件 : %s%n", excludeFiles);
            System.out.println("====================================");

            long start = System.currentTimeMillis();
            FolderEncryptor.EncryptResult result =
                    FolderEncryptor.encrypt(sourceDir, targetDir, password, excludeDirs, excludeFiles);
            long elapsed = System.currentTimeMillis() - start;

            System.out.println("====================================");
            System.out.printf("[完成] %s（耗时 %.1f 秒）%n", result, elapsed / 1000.0);

        } else if ("decrypt".equals(mode)) {
            System.out.printf(">> 解密模式%n  加密目录 : %s%n  输出目录 : %s%n", sourceDir, targetDir);
            System.out.println("====================================");

            long start = System.currentTimeMillis();
            FolderEncryptor.EncryptResult result =
                    FolderEncryptor.decrypt(sourceDir, targetDir, password);
            long elapsed = System.currentTimeMillis() - start;

            System.out.println("====================================");
            System.out.printf("[完成] %s（耗时 %.1f 秒）%n", result, elapsed / 1000.0);

        } else {
            System.err.println("[错误] 未知模式：" + mode + "，请使用 encrypt 或 decrypt");
            printUsage();
            System.exit(1);
        }
    }

    // ── 交互式密码输入 ────────────────────────────────────────

    private static char[] readPasswordInteractive(String mode) {
        Console console = System.console();
        if (console == null) {
            System.out.print("请输入密码（注意：当前环境无法隐藏输入）: ");
            return new java.util.Scanner(System.in).nextLine().toCharArray();
        }

        char[] password = console.readPassword(
                "请输入%s密码: ", "encrypt".equals(mode) ? "加密" : "解密");

        if ("encrypt".equals(mode)) {
            char[] confirm = console.readPassword("请再次确认密码: ");
            if (!Arrays.equals(password, confirm)) {
                Arrays.fill(confirm, '\0');
                System.err.println("[错误] 两次输入的密码不一致，操作取消");
                System.exit(1);
            }
            Arrays.fill(confirm, '\0');
        }
        return password;
    }

    private static void printUsage() {
        System.out.println("用法:");
        System.out.println("  java -jar folder-encryptor.jar encrypt <源目录> <加密输出目录> [密码] [选项]");
        System.out.println("  java -jar folder-encryptor.jar decrypt <加密目录> <解密输出目录> [密码]");
        System.out.println();
        System.out.println("选项 (encrypt):");
        System.out.println("  --exclude <目录名,...>       排除目录（默认：.git,.idea,node_modules,__pycache__）");
        System.out.println("  --exclude-files <文件名,...> 排除文件（默认：.DS_Store,Thumbs.db,desktop.ini）");
        System.out.println("  --no-exclude                 不排除任何内容，加密全部文件");
        System.out.println();
        System.out.println("示例:");
        System.out.println("  # 使用默认排除列表（推荐）");
        System.out.println("  java -jar folder-encryptor.jar encrypt ./my_project ./my_project_enc");
        System.out.println();
        System.out.println("  # 自定义排除目录");
        System.out.println("  java -jar folder-encryptor.jar encrypt ./project ./project_enc mypass --exclude .git,.idea,node_modules,target");
        System.out.println();
        System.out.println("  # 解密还原");
        System.out.println("  java -jar folder-encryptor.jar decrypt ./my_project_enc ./my_project_restored");
    }
}
