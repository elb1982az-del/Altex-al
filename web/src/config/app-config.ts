import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Altex-al",
  version: packageJson.version,
  copyright: `© ${currentYear}, Altex-al.`,
  meta: {
    title: t("Altex-al — Autonomous Penetration Testing Console"),
    description: t("Console for the LLM-driven autonomous penetration testing system"),
  },
};
