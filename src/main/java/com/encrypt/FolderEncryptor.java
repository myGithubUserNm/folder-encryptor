package com.encrypt;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.Base64;

/**
 * 文件夹加密/解密器（支持内容加密 + 文件名/目录名加密 + 目录排除）。
 *
 * 加密后目录结构：
 * ┌─ .salt           (16字节随机盐，明文，用于密钥派生)
 * ├─ _manifest.enc   (加密的路径映射清单，记录 加密路径 → 原始路径)
 * └─ [加密目录名]/
 *       └─ [加密文件名]   (内容为 IV + 密文 + Tag)
 *
 * 文件名/目录名加密格式：
 *   Base64URL( IV(12字节) + AES-GCM(原始名称字节) + Tag(16字节) )
 *   → 结果为纯 ASCII，文件系统安全，无特殊字符
 *
 * 解密流程：
 *   1. 解密 _manifest.enc → 获得 加密相对路径 → 原始相对路径 的映射
 *   2. 按清单逐文件解密内容并还原到原始路径（清单中没有的目录不会被还原）
 */
public class FolderEncryptor {

    private static final String SALT_FILENAME     = ".salt";
    private static final String MANIFEST_FILENAME = "_manifest.enc";

    /** 文件系统名称字节上限（多数系统为 255，保留15字节余量） */
    private static final int MAX_NAME_BYTES = 240;

    /** 默认排除的目录名（加密时跳过整个子树，解密时不还原） */
    public static final Set<String> DEFAULT_EXCLUDE_DIRS;
    static {
        Set<String> s = new LinkedHashSet<>();
        s.add(".git");          // Git 元数据，加密目录要有自己的新 .git
        s.add(".idea");         // IntelliJ IDEA 配置，打开时自动重建
        s.add("node_modules");  // JS 依赖，npm install 可还原
        s.add("__pycache__");   // Python 字节码缓存，运行时自动生成
        DEFAULT_EXCLUDE_DIRS = Collections.unmodifiableSet(s);
    }

    /** 默认排除的文件名（加密时跳过单个文件） */
    public static final Set<String> DEFAULT_EXCLUDE_FILES;
    static {
        Set<String> s = new LinkedHashSet<>();
        s.add(".DS_Store");    // macOS 目录元数据，其他平台无意义
        s.add("Thumbs.db");    // Windows 缩略图缓存
        s.add("desktop.ini");  // Windows 文件夹配置
        DEFAULT_EXCLUDE_FILES = Collections.unmodifiableSet(s);
    }

    // 保持向后兼容：原 DEFAULT_EXCLUDES 指向目录排除
    public static final Set<String> DEFAULT_EXCLUDES = DEFAULT_EXCLUDE_DIRS;

    // ── 加密 ──────────────────────────────────────────────────

    /** 使用默认排除列表加密（目录：.git/.idea/node_modules/__pycache__；文件：.DS_Store/Thumbs.db 等） */
    public static EncryptResult encrypt(Path sourceDir, Path targetDir, char[] password)
            throws Exception {
        return encrypt(sourceDir, targetDir, password, DEFAULT_EXCLUDE_DIRS, DEFAULT_EXCLUDE_FILES);
    }

    /** 兼容旧签名：只传目录排除列表，文件排除使用默认值 */
    public static EncryptResult encrypt(Path sourceDir, Path targetDir, char[] password,
                                        Set<String> excludeDirs)
            throws Exception {
        return encrypt(sourceDir, targetDir, password, excludeDirs, DEFAULT_EXCLUDE_FILES);
    }

    /**
     * 加密文件夹，支持目录级和文件级排除。
     *
     * @param excludeDirs  要排除的目录名集合（按名称匹配，任意层级生效）
     * @param excludeFiles 要排除的文件名集合（按名称精确匹配）
     */
    public static EncryptResult encrypt(Path sourceDir, Path targetDir, char[] password,
                                        Set<String> excludeDirs, Set<String> excludeFiles)
            throws Exception {

        final Set<String> excluded      = (excludeDirs  != null) ? excludeDirs  : Collections.<String>emptySet();
        final Set<String> excludedFiles = (excludeFiles != null) ? excludeFiles : Collections.<String>emptySet();

        validateSource(sourceDir);
        Files.createDirectories(targetDir);

        // 1. 生成并保存 salt
        byte[] salt = CryptoEngine.generateSalt();
        Files.write(targetDir.resolve(SALT_FILENAME), salt);

        // 2. 初始化加密引擎
        final CryptoEngine engine = new CryptoEngine(password, salt);
        Arrays.fill(password, '\0');

        final AtomicInteger successCount = new AtomicInteger(0);
        final AtomicInteger failCount    = new AtomicInteger(0);
        final AtomicInteger skipCount    = new AtomicInteger(0);

        // 清单行：文件用 "F\t加密相对路径\t原始相对路径"，空目录用 "D\t加密相对路径\t原始相对路径"
        final List<String> manifestLines = new ArrayList<>();

        final Path finalSourceDir = sourceDir;
        final Path finalTargetDir = targetDir;

        Files.walkFileTree(sourceDir, new SimpleFileVisitor<Path>() {

            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs)
                    throws IOException {
                if (dir.equals(finalSourceDir)) return FileVisitResult.CONTINUE;

                String dirName = dir.getFileName().toString();

                // ── 排除逻辑：命中则跳过整个子树 ────────────────
                if (excluded.contains(dirName)) {
                    Path relative = finalSourceDir.relativize(dir);
                    long fileCount = countFiles(dir);
                    skipCount.addAndGet((int) fileCount);
                    System.out.printf("  [排除] %s/  (%d 个文件，已跳过)%n",
                            relative, fileCount);
                    return FileVisitResult.SKIP_SUBTREE;
                }

                Path relative = finalSourceDir.relativize(dir);
                try {
                    Path encRelative = encryptRelativePath(engine, relative);
                    Files.createDirectories(finalTargetDir.resolve(encRelative));
                    // 记录目录映射（空目录靠此条目还原，非空目录解密文件时也会隐式创建）
                    manifestLines.add("D\t" + encRelative.toString() + "\t" + relative.toString());
                } catch (Exception e) {
                    System.err.printf("  [警告] 目录创建失败 %s -> %s%n",
                            relative, e.getMessage());
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs)
                    throws IOException {
                Path relative = finalSourceDir.relativize(file);
                String fileName = file.getFileName().toString();

                // ── 文件级排除逻辑 ────────────────────────────────
                if (excludedFiles.contains(fileName)) {
                    skipCount.incrementAndGet();
                    System.out.printf("  [排除] %s  (系统/临时文件，已跳过)%n", relative);
                    return FileVisitResult.CONTINUE;
                }

                try {
                    // 加密路径（每个目录名/文件名分别加密）
                    Path encRelative = encryptRelativePath(engine, relative);
                    Path targetFile  = finalTargetDir.resolve(encRelative);

                    // 确保父目录已创建
                    if (targetFile.getParent() != null) {
                        Files.createDirectories(targetFile.getParent());
                    }

                    // 加密文件内容
                    byte[] plaintext  = Files.readAllBytes(file);
                    byte[] ciphertext = engine.encrypt(plaintext);
                    Files.write(targetFile, ciphertext);

                    // 记录到清单（F = 文件）
                    manifestLines.add("F\t" + encRelative.toString() + "\t" + relative.toString());

                    successCount.incrementAndGet();
                    System.out.printf("  [加密] %-50s  ->  %s%n",
                            relative, encRelative);

                } catch (Exception e) {
                    failCount.incrementAndGet();
                    System.err.printf("  [失败] %s -> %s%n", relative, e.getMessage());
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path file, IOException exc) {
                failCount.incrementAndGet();
                System.err.printf("  [跳过] 无法读取 %s -> %s%n",
                        finalSourceDir.relativize(file), exc.getMessage());
                return FileVisitResult.CONTINUE;
            }
        });

        // 3. 序列化并加密清单
        StringBuilder sb = new StringBuilder();
        for (String line : manifestLines) {
            sb.append(line).append("\n");
        }
        byte[] manifestBytes     = sb.toString().getBytes(StandardCharsets.UTF_8);
        byte[] encryptedManifest = engine.encrypt(manifestBytes);
        Files.write(targetDir.resolve(MANIFEST_FILENAME), encryptedManifest);

        System.out.printf("%n  [清单] %s 已生成（%d 条记录）%n",
                MANIFEST_FILENAME, manifestLines.size());
        if (!excluded.isEmpty() || !excludedFiles.isEmpty()) {
            System.out.printf("  [排除] 目录 %s + 文件 %s（共跳过 %d 个）%n",
                    excluded, excludedFiles, skipCount.get());
        }

        // 在加密目录根部自动生成 .gitignore，防止 IDE/OS 生成的文件被意外提交
        writeEncryptedGitignore(targetDir, excludedFiles);

        return new EncryptResult(successCount.get(), failCount.get(), skipCount.get());
    }

    // ── 解密 ──────────────────────────────────────────────────

    public static EncryptResult decrypt(Path encryptedDir, Path targetDir, char[] password)
            throws Exception {

        validateSource(encryptedDir);

        // 1. 读取 salt
        Path saltFile = encryptedDir.resolve(SALT_FILENAME);
        if (!Files.exists(saltFile)) {
            throw new FileNotFoundException(
                    "找不到 .salt 文件，该目录可能不是由本工具加密的：" + encryptedDir);
        }
        byte[] salt = Files.readAllBytes(saltFile);

        // 2. 初始化解密引擎
        final CryptoEngine engine = new CryptoEngine(password, salt);
        Arrays.fill(password, '\0');

        // 3. 解密并解析清单
        Path manifestFile = encryptedDir.resolve(MANIFEST_FILENAME);
        if (!Files.exists(manifestFile)) {
            throw new FileNotFoundException(
                    "找不到 " + MANIFEST_FILENAME + "，无法还原文件名/目录名：" + encryptedDir);
        }
        byte[] encManifest = Files.readAllBytes(manifestFile);
        byte[] rawManifest = engine.decrypt(encManifest);
        String manifestStr = new String(rawManifest, StandardCharsets.UTF_8);

        // 解析清单（每行：类型 TAB 加密路径 TAB 原始路径）
        // 类型：F = 文件，D = 目录
        List<String[]> entries = new ArrayList<>();
        for (String line : manifestStr.split("\n")) {
            if (line.trim().isEmpty()) continue;
            String[] parts = line.split("\t", 3);
            if (parts.length < 3) {
                System.err.printf("  [警告] 清单格式错误，跳过行：%s%n", line);
                continue;
            }
            // parts[0]=类型, parts[1]=加密路径, parts[2]=原始路径
            entries.add(new String[]{ parts[0], parts[1], parts[2] });
        }
        long dirCount  = 0;
        long fileCount = 0;
        for (String[] e : entries) {
            if ("D".equals(e[0])) dirCount++; else fileCount++;
        }
        System.out.printf("  [清单] 解析到 %d 条记录（目录 %d，文件 %d）%n%n",
                entries.size(), dirCount, fileCount);

        Files.createDirectories(targetDir);

        int successCount = 0, failCount = 0;

        // 4. 按清单逐条还原（先创建目录，再解密文件）
        for (String[] entry : entries) {
            String type       = entry[0]; // "D" 或 "F"
            String encRelStr  = entry[1];
            String origRelStr = entry[2];

            Path targetPath = targetDir.resolve(origRelStr);

            try {
                if ("D".equals(type)) {
                    // 还原目录（createDirectories 是幂等操作，重复调用无害）
                    Files.createDirectories(targetPath);
                    // 目录不计入 successCount（只统计文件）

                } else {
                    // 还原文件
                    Path encFile = encryptedDir.resolve(encRelStr);
                    if (!Files.exists(encFile)) {
                        throw new FileNotFoundException("加密文件不存在：" + encFile);
                    }

                    if (targetPath.getParent() != null) {
                        Files.createDirectories(targetPath.getParent());
                    }

                    byte[] ciphertext = Files.readAllBytes(encFile);
                    byte[] plaintext  = engine.decrypt(ciphertext);
                    Files.write(targetPath, plaintext);

                    successCount++;
                    System.out.printf("  [解密] %-50s  ->  %s%n", encRelStr, origRelStr);
                }

            } catch (Exception e) {
                failCount++;
                System.err.printf("  [失败] [%s] %s -> %s%n", type, encRelStr, e.getMessage());
            }
        }

        return new EncryptResult(successCount, failCount, 0);
    }

    // ── 名称加密工具方法 ──────────────────────────────────────

    /**
     * 对相对路径的每个组成部分（目录名/文件名）分别加密。
     * 示例：src/scripts/tool.ts → aGVs/bG8w/d29y
     */
    private static Path encryptRelativePath(CryptoEngine engine, Path relativePath)
            throws Exception {
        if (relativePath.getNameCount() == 0) return relativePath;

        String[] encComponents = new String[relativePath.getNameCount()];
        for (int i = 0; i < relativePath.getNameCount(); i++) {
            encComponents[i] = encryptName(engine, relativePath.getName(i).toString());
        }

        Path result = Paths.get(encComponents[0]);
        for (int i = 1; i < encComponents.length; i++) {
            result = result.resolve(encComponents[i]);
        }
        return result;
    }

    /**
     * 加密单个名称字符串，返回 Base64URL 编码（文件系统安全）。
     * 格式：Base64URL( IV(12) + Ciphertext + Tag(16) )
     */
    private static String encryptName(CryptoEngine engine, String name) throws Exception {
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = engine.encrypt(nameBytes);
        String encoded   = Base64.getUrlEncoder().withoutPadding().encodeToString(encrypted);

        if (encoded.getBytes(StandardCharsets.UTF_8).length > MAX_NAME_BYTES) {
            throw new IllegalArgumentException(String.format(
                    "名称加密后超出文件系统限制（原名：\"%s\" %d字节，加密后：%d字节 > %d上限）",
                    name, nameBytes.length, encoded.length(), MAX_NAME_BYTES));
        }
        return encoded;
    }

    // ── 辅助 ──────────────────────────────────────────────────

    private static void validateSource(Path dir) throws IOException {
        if (!Files.exists(dir)) {
            throw new FileNotFoundException("目录不存在：" + dir);
        }
        if (!Files.isDirectory(dir)) {
            throw new NotDirectoryException(dir.toString());
        }
    }

    /**
     * 在加密输出目录中生成 .gitignore，防止 IDE/OS 自动生成的文件污染加密仓库。
     * 包含：.idea/（IDEA 自动创建）、.DS_Store、Thumbs.db 等。
     */
    private static void writeEncryptedGitignore(Path targetDir, Set<String> excludedFiles)
            throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("# 由 folder-encryptor 自动生成\n");
        sb.append("# 防止 IDE 和操作系统自动生成的文件污染加密仓库\n\n");

        sb.append("# IDE 配置（打开加密目录时 IDE 会自动创建）\n");
        sb.append(".idea/\n");
        sb.append("*.iml\n");
        sb.append(".vscode/\n\n");

        sb.append("# macOS 系统文件\n");
        sb.append(".DS_Store\n");
        sb.append(".AppleDouble\n\n");

        sb.append("# Windows 系统文件\n");
        sb.append("Thumbs.db\n");
        sb.append("desktop.ini\n\n");

        sb.append("# 日志\n");
        sb.append("*.log\n");

        Path gitignorePath = targetDir.resolve(".gitignore");
        Files.write(gitignorePath, sb.toString().getBytes(StandardCharsets.UTF_8));
        System.out.printf("  [生成] .gitignore 已写入加密目录（防止 IDE/OS 文件污染）%n");
    }

    /** 统计目录下的文件总数（递归），用于显示跳过数量 */
    private static long countFiles(Path dir) {
        try {
            final long[] count = {0};
            Files.walkFileTree(dir, new SimpleFileVisitor<Path>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    count[0]++;
                    return FileVisitResult.CONTINUE;
                }
            });
            return count[0];
        } catch (IOException e) {
            return 0;
        }
    }

    // ── 结果类 ────────────────────────────────────────────────

    public static class EncryptResult {
        private final int success;
        private final int failed;
        private final int skipped;

        public EncryptResult(int success, int failed, int skipped) {
            this.success = success;
            this.failed  = failed;
            this.skipped = skipped;
        }

        public int getSuccess() { return success; }
        public int getFailed()  { return failed; }
        public int getSkipped() { return skipped; }

        @Override
        public String toString() {
            if (skipped > 0) {
                return String.format("完成：成功 %d 个，失败 %d 个，已排除跳过 %d 个",
                        success, failed, skipped);
            }
            return String.format("完成：成功 %d 个，失败 %d 个", success, failed);
        }
    }
}
