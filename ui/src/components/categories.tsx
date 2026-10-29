import { Cookie, File, FileCode, FileText, Film, Image as ImageIcon, KeyRound, Mail, Music, Package, type LucideIcon } from "lucide-react";
import type { Category } from "../lib/api";

/**
 * How each kind of file looks. What people care about stands out (secrets in
 * deep red, then documents, photos and so on in strong colours); code and
 * system files are pale, so they sit in the background. `block` colours a
 * filled block and its text, `dot` a swatch.
 */
export const CATEGORY_META: Record<Category, { label: string; description: string; icon: LucideIcon; block: string; dot: string }> = {
  secret: { label: "Secrets", description: "Passwords, keys, tokens and credential files", icon: KeyRound, block: "bg-red-800 text-white", dot: "bg-red-800" },
  document: { label: "Documents", description: "PDFs, Word and spreadsheet files, e-books", icon: FileText, block: "bg-amber-500 text-amber-950", dot: "bg-amber-500" },
  image: { label: "Photos", description: "Photos and pictures", icon: ImageIcon, block: "bg-fuchsia-600 text-white", dot: "bg-fuchsia-600" },
  video: { label: "Video", description: "Movies and recordings", icon: Film, block: "bg-violet-600 text-white", dot: "bg-violet-600" },
  audio: { label: "Audio", description: "Music and voice recordings", icon: Music, block: "bg-indigo-500 text-white", dot: "bg-indigo-500" },
  message: { label: "Mail & chat", description: "Email and chat apps' data", icon: Mail, block: "bg-orange-500 text-orange-950", dot: "bg-orange-500" },
  browser: { label: "Browser data", description: "Cookies, saved logins and history", icon: Cookie, block: "bg-cyan-700 text-white", dot: "bg-cyan-700" },
  code: { label: "Code & text", description: "Source code, settings and plain text", icon: FileCode, block: "bg-slate-300 text-slate-700 dark:bg-slate-700 dark:text-slate-200", dot: "bg-slate-400" },
  system: { label: "Apps & system", description: "Programs, libraries, build output and the AI tools' own folders", icon: Package, block: "bg-zinc-200 text-zinc-500 dark:bg-zinc-800 dark:text-zinc-400", dot: "bg-zinc-300 dark:bg-zinc-600" },
  other: { label: "Other", description: "Anything else", icon: File, block: "bg-stone-300 text-stone-700 dark:bg-stone-700 dark:text-stone-200", dot: "bg-stone-400" },
};
