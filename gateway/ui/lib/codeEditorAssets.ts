// The code editor component loads its engine from a public CDN by default.
// The build copies the engine into the dashboard instead (scripts/build.sh),
// so the dashboard needs no outside host and the content policy can forbid them.
import { withBasePath } from "@/lib/utils/basePath";
import { loader } from "@monaco-editor/react";

loader.config({ paths: { vs: withBasePath("/monaco/vs") } });
