export const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  ".venv",
  "venv",
  "__pycache__",
  "vendor",
  "Pods",
  ".gradle",
  ".idea",
  ".next",
  ".nuxt",
  ".cache"
]);

export const BINARY_EXT = /\.(png|jpe?g|gif|webp|bmp|ico|icns|svgz|pdf|zip|gz|tgz|bz2|xz|7z|rar|jar|war|apk|aab|ipa|exe|dll|so|dylib|bin|class|pyc|o|a|wasm|mp3|mp4|m4a|wav|ogg|webm|mov|avi|mkv|woff2?|ttf|otf|eot|psd|ai|sketch|fig|xcf|db|sqlite3?|heic)$/i;

export const KEYSTORE_EXT = /\.(p12|pfx|jks|keystore|bks|kdb|p7b|p7c)$/i;

export const DER_EXT = /\.(der|cer|crt)$/i;

export const MAX_SIZE = 2 * 1024 * 1024;

export function skipDir(path, extraSkipDirs) {
  const segs = String(path).replace(/\\/g, "/").split("/").slice(0, -1);
  return segs.some(seg => SKIP_DIRS.has(seg) || (extraSkipDirs && extraSkipDirs.has(seg)));
}
