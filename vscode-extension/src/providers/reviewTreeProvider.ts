import * as vscode from "vscode";
import { ReviewBoardResponse } from "../models/contract";

class ReviewTreeItem extends vscode.TreeItem {
  constructor(
    label: string,
    collapsibleState: vscode.TreeItemCollapsibleState,
    public readonly children?: ReviewTreeItem[],
    description?: string,
    iconId?: string,
    command?: vscode.Command
  ) {
    super(label, collapsibleState);
    this.description = description;
    if (iconId) {
      this.iconPath = new vscode.ThemeIcon(iconId);
    }
    if (command) {
      this.command = command;
    }
  }
}

export class ReviewTreeProvider implements vscode.TreeDataProvider<ReviewTreeItem> {
  private readonly onDidChangeEmitter = new vscode.EventEmitter<ReviewTreeItem | undefined>();
  public readonly onDidChangeTreeData = this.onDidChangeEmitter.event;

  private board: ReviewBoardResponse | null = null;
  private statusMessage = "Review Room inactive or disconnected";

  public update(board: ReviewBoardResponse | null, statusMessage?: string): void {
    this.board = board;
    if (statusMessage !== undefined) {
      this.statusMessage = statusMessage;
    }
    this.onDidChangeEmitter.fire(undefined);
  }

  public getTreeItem(element: ReviewTreeItem): vscode.TreeItem {
    return element;
  }

  public getChildren(element?: ReviewTreeItem): ReviewTreeItem[] {
    if (element) {
      return element.children || [];
    }
    if (!this.board || !this.board.ok) {
      return [
        new ReviewTreeItem(
          this.board?.error || this.statusMessage,
          vscode.TreeItemCollapsibleState.None,
          undefined,
          undefined,
          "info"
        ),
      ];
    }

    const roots: ReviewTreeItem[] = [];
    const stage = this.board.review_stage || "unknown";
    const reqObs = this.board.independent_review?.required_observers?.length ?? 0;
    const doneObs = this.board.independent_review?.completed_observers?.length ?? 0;

    roots.push(
      new ReviewTreeItem(
        `Stage: ${stage}`,
        vscode.TreeItemCollapsibleState.None,
        undefined,
        reqObs > 0 ? `independent ${doneObs}/${reqObs}` : undefined,
        "eye"
      )
    );

    const findings = this.board.findings || [];
    const findingItems = findings.map((f) => {
      const firstRev = f.evidence?.[0]?.revision_id;
      const cmd: vscode.Command | undefined = firstRev
        ? {
            command: "lapo.openRevisionDiff",
            title: "Open Revision Diff",
            arguments: [firstRev],
          }
        : undefined;
      return new ReviewTreeItem(
        f.title || f.finding_id || "Finding",
        vscode.TreeItemCollapsibleState.None,
        undefined,
        `${(f.severity || "info").toUpperCase()} • ${f.actor_id || ""}`,
        f.severity === "critical" || f.severity === "high" ? "error" : "warning",
        cmd
      );
    });

    roots.push(
      new ReviewTreeItem(
        `Findings (${findings.length})`,
        findingItems.length > 0 ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.Collapsed,
        findingItems.length > 0
          ? findingItems
          : [new ReviewTreeItem("No review findings recorded", vscode.TreeItemCollapsibleState.None)],
        undefined,
        "comment-discussion"
      )
    );

    const proposals = this.board.proposals || [];
    const propItems = proposals.map((p) => {
      return new ReviewTreeItem(
        p.decision_id || "Proposal",
        vscode.TreeItemCollapsibleState.None,
        undefined,
        `${p.status || "pending"} • ${p.priority || "medium"}`,
        "git-pull-request"
      );
    });

    roots.push(
      new ReviewTreeItem(
        `Proposals (${proposals.length})`,
        propItems.length > 0 ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.Collapsed,
        propItems.length > 0
          ? propItems
          : [new ReviewTreeItem("No pending proposals", vscode.TreeItemCollapsibleState.None)],
        undefined,
        "checklist"
      )
    );

    return roots;
  }
}
