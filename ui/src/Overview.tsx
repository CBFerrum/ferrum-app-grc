// The risk dashboard inside the app: the package's "Risk and compliance" dashboard, every figure read as the viewer,
// and a print of it. The panel owns the loading, missing, no-access and error states.

import { t } from "@ferrum/client";
import { DashboardPanel } from "@ferrum/records";
import { Button, PageHead, PageStack, useShellTitle } from "@ferrum/kit";

export function Overview() {
  useShellTitle(t("Risk overview"));
  return (
    <PageStack>
      <PageHead
        title={t("Risk overview")}
        actions={
          <span className="grc-no-print">
            <Button icon="printer" onClick={() => window.print()}>
              {t("Print")}
            </Button>
          </span>
        }
      />
      <DashboardPanel package="grc" label="Risk and compliance" />
    </PageStack>
  );
}
