import * as vscode from "vscode";
import { LocksResponse } from "../models/contract";

class LockTreeItem extends vscode.TreeItem {
  constructor(
    label: string,
    collapsibleState: vscode.TreeItemCollapsibleState,
    public readonly children?: LockTreeItem[],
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

export class LockTreeProvider implements vscode.TreeDataProvider<LockTreeItem> {
  private readonly onDidChangeEmitter = new vscode.EventEmitter<LockTreeItem | undefined>();
  public readonly onDidChangeTreeData = this.onDidChangeEmitter.event;

  private locksData: LocksResponse | null = null;
  private statusMessage = "Disconnected";

  public update(locksData: LocksResponse | null, statusMessage?: string): void {
    this.locksData = locksData;
    if (statusMessage !== undefined) {
      this.statusMessage = statusMessage;
    }
    this.onDidChangeEmitter.fire(undefined);
  }

  public getTreeItem(element: LockTreeItem): vscode.TreeItem {
    return element;
  }

  public getChildren(element?: LockTreeItem): LockTreeItem[] {
    if (element) {
      return element.children || [];
    }
    if (!this.locksData) {
      return [new LockTreeItem(this.statusMessage, vscode.TreeItemCollapsibleState.None, undefined, undefined, "info")];
    }

    const roots: LockTreeItem[] = [];

    const lockChildren = (this.locksData.locks || []).map((item) => {
      const shortSha = (item.sha256 || "").slice(0, 12);
      const desc = `P${item.owner_phase_id ?? "?"} • sha256:${shortSha}`;
      return new LockTreeItem(item.path, vscode.TreeItemCollapsibleState.None, undefined, desc, "lock");
    });

    roots.push(
      new LockTreeItem(
        `Locked Files (${this.locksData.locked_count})`,
        lockChildren.length > 0 ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.Collapsed,
        lockChildren.length > 0
          ? lockChildren
          : [new LockTreeItem("No locked files", vscode.TreeItemCollapsibleState.None)],
        this.locksData.integrity_checked
          ? this.locksData.integrity_ok
            ? "integrity OK"
            : `${(this.locksData.integrity_issues || []).length} issue(s)`
          : undefined,
        this.locksData.integrity_ok === false ? "warning" : "shield"
      )
    );

    // Repair Queue directly reflects FileLockManager.list_repair_queue_dicts() from lapo_list_locks
    const repairChildren = (this.locksData.repair_queue || []).map((rq) => {
      const state = rq.reverified ? "reverified" : rq.modified ? "modified" : "unlocked";
      return new LockTreeItem(
        rq.path,
        vscode.TreeItemCollapsibleState.None,
        undefined,
        `${state}${rq.reason ? ` • ${rq.reason}` : ""}`,
        "tools"
      );
    });

    roots.push(
      new LockTreeItem(
        `Repair Queue (${this.locksData.repair_queue_count})`,
        repairChildren.length > 0 ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.Collapsed,
        repairChildren.length > 0
          ? repairChildren
          : [new LockTreeItem("Repair queue is empty", vscode.TreeItemCollapsibleState.None)],
        undefined,
        "wrench"
      )
    );

    return roots;
  }
}
