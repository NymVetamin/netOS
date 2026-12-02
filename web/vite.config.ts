import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// emptyOutDir стирает каталог целиком вместе с .gitkeep, а без хотя бы одного
// файла в webdist не собирается go:embed на чистом клоне. Возвращаем метку
// сразу после сборки, чтобы репозиторий не оказывался «грязным».
//
// Файл пустой намеренно. Любое содержимое означает перевод строки, а он у
// разработки на Windows и у сборки на Linux разный: git хранит LF, в рабочее
// дерево отдаёт CRLF, и метка, записанная с CRLF, на Linux выглядит изменённым
// файлом. Проверка «сборка не загрязнила репозиторий» падала именно на этом —
// и только в CI, потому что локально расхождения не видно.
const keepEmbedDir = (outDir: string) => ({
  name: "netos-keep-embed-dir",
  closeBundle() {
    const path = fileURLToPath(new URL(`${outDir}/.gitkeep`, import.meta.url));
    writeFileSync(path, "");
  },
});

// Сборка кладётся прямо в каталог, который встраивается в бинарник netosd.
// Отдельного шага копирования нет намеренно: рассинхронизация между собранным
// интерфейсом и бинарником — источник трудноуловимых ошибок.
export default defineConfig({
  plugins: [react(), keepEmbedDir("../backend/internal/api/webdist")],
  build: {
    outDir: "../backend/internal/api/webdist",
    emptyOutDir: true,
    // Один файл на ассет без хэшей: панель отдаётся с самого роутера,
    // кэш сбрасывается вместе с обновлением бинарника.
    rollupOptions: {
      output: {
        entryFileNames: "app.js",
        chunkFileNames: "app-[name].js",
        // Numbered font names depend on the order Rollup receives the files.
        assetFileNames: ({ names }) => names.some(name => /\.woff2?$/.test(name)) ? "[name][extname]" : "app.[ext]",
      },
    },
  },
  server: {
    proxy: {
      "/api": {
        target: `https://${process.env.NETOS_DEV_API_HOST || "127.0.0.1:8443"}`,
        changeOrigin: true,
        secure: true,
      },
    },
  },
});
