import * as vscode from "vscode";
import { PhaseItem, PhasePlanResponse } from "../models/contract";

class PhaseTreeItem extends vscode.TreeItem {
  constructor(
    label: string,
    collapsibleState: vscode.TreeItemCollapsibleState,
    public readonly children?: PhaseTreeItem[],
    description?: string,
    iconId?: string
  ) {
    super(label, collapsibleState);
    this.description = description;
    if (iconId) {
      this.iconPath = new vscode.ThemeIcon(iconId);
    }
  }
}

export class PhaseTreeProvider implements vscode.TreeDataProvider<PhaseTreeItem> {
  private readonly onDidChangeEmitter = new vscode.EventEmitter<PhaseTreeItem | undefined>();
  public readonly onDidChangeTreeData = this.onDidChangeEmitter.event;

  private plan: PhasePlanResponse | null = null;
  private statusMessage = "Disconnected — run 'LAPO: Connect to Server'";

  public update(plan: PhasePlanResponse | null, statusMessage?: string): void {
    this.plan = plan;
    if (statusMessage !== undefined) {
      this.statusMessage = statusMessage;
    }
    this.onDidChangeEmitter.fire(undefined);
  }

  public getTreeItem(element: PhaseTreeItem): vscode.TreeItem {
    return element;
  }

  public getChildren(element?: PhaseTreeItem): PhaseTreeItem[] {
    if (element) {
      return element.children || [];
    }
    if (!this.plan) {
      return [new PhaseTreeItem(this.statusMessage, vscode.TreeItemCollapsibleState.None, undefined, undefined, "info")];
    }
    if (!this.plan.exists || !this.plan.phases.length) {
      return [new PhaseTreeItem("No phase execution plan configured", vscode.TreeItemCollapsibleState.None, undefined, undefined, "circle-slash")];
    }
    return this.plan.phases.map((ph) => this.buildPhaseNode(ph, this.plan?.active_phase_id === ph.id));
  }

  private buildPhaseNode(ph: PhaseItem, isActive: boolean): PhaseTreeItem {
    const details: PhaseTreeItem[] = [];
    details.push(
      new PhaseTreeItem(
        `Status: ${ph.status}`,
        vscode.TreeItemCollapsibleState.None,
        undefined,
        ph.last_verification_status ? `last check: ${ph.last_verification_status}` : undefined,
        "pulse"
      )
    );
    if (ph.verification_commands && ph.verification_commands.length > 0) {
      for (const cmd of ph.verification_commands) {
        details.push(new PhaseTreeItem(cmd, vscode.TreeItemCollapsibleState.None, undefined, "check", "beaker"));
      }
    }
    if (ph.created_or_modified_files && ph.created_or_modified_files.length > 0) {
      for (const f of ph.created_or_modified_files) {
        details.push(new PhaseTreeItem(f, vscode.TreeItemCollapsibleState.None, undefined, "modified", "file-code"));
      }
    }

    const icon =
      ph.status === "completed"
        ? "pass-filled"
        : isActive
          ? "play-circle"
          : ph.status === "failed"
            ? "error"
            : "circle-outline";
    const desc = isActive ? `ACTIVE • ${ph.status}` : ph.status;

    return new PhaseTreeItem(
      `Phase ${ph.id}: ${ph.name}`,
      isActive ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.Collapsed,
      details,
      desc,
      icon
    );
  }
}
