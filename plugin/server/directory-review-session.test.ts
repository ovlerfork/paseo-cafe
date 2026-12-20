import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { delimiter, join } from "node:path"
import { afterEach, describe, expect, it, vi } from "vitest"

const state = vi.hoisted(() => ({
  verdict: undefined as unknown,
  removeProject: undefined as unknown as ReturnType<typeof vi.fn>,
  cleanup: undefined as unknown as ReturnType<typeof vi.fn>,
}))

vi.mock("@getpaseo/client/node", () => ({
  createHostClient: () => ({
    connect: async () => {},
    close: async () => {},
    getLastServerInfoMessage: () => ({ serverId: "srv" }),
    removeProject: state.removeProject,
  }),
}))
vi.mock("@getpaseo/client", () => ({
  createPaseoApi: () => ({
    projects: {
      list: async () => ({
        projects: [
          { projectId: "review-project", projectRootPath: "/tmp/stage/review" },
          { projectId: "other-project", projectRootPath: "/home/user/review" },
        ],
      }),
    },
  }),
}))
vi.mock("./candidate-staging", () => ({
  stagePluginCandidate: async () => ({
    repositoryPath: "/tmp/stage/review",
    refName: "main",
    cleanup: state.cleanup,
  }),
}))
vi.mock("./security-review", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./security-review")>()),
  reviewPluginCandidate: async () => {
    if (state.verdict instanceof Error) throw state.verdict
    return state.verdict
  },
}))

import { openDirectoryReviewSession } from "./directory"

const originalPath = process.env.PATH
let shimDir: string | undefined

afterEach(async () => {
  process.env.PATH = originalPath
  if (shimDir) await rm(shimDir, { recursive: true, force: true })
  shimDir = undefined
})

async function review() {
  shimDir = await mkdtemp(join(tmpdir(), "paseo-review-session-"))
  const shim = join(shimDir, "paseo")
  await writeFile(
    shim,
    `#!/bin/sh\necho '{"home":"/nonexistent","listen":"127.0.0.1:1","serverId":"srv"}'\n`,
    "utf8"
  )
  await chmod(shim, 0o755)
  process.env.PATH = `${shimDir}${delimiter}${originalPath ?? ""}`
  return openDirectoryReviewSession(async () => "codex/test-model")(
    async (session) =>
      session.review({} as Parameters<typeof session.review>[0])
  )
}

describe.skipIf(process.platform === "win32")(
  "directory review session cleanup",
  () => {
    const setup = (verdict: unknown) => {
      state.verdict = verdict
      state.removeProject = vi.fn(async () => ({ removedWorkspaceIds: [] }))
      state.cleanup = vi.fn(async () => {})
    }

    it("removes the review project and staging when approved", async () => {
      setup({ approved: true, reason: "ok" })
      await review()
      expect(state.removeProject).toHaveBeenCalledOnce()
      expect(state.removeProject).toHaveBeenCalledWith("review-project")
      expect(state.cleanup).toHaveBeenCalledOnce()
    })

    it("removes the review project when the plugin is blocked", async () => {
      setup({ approved: false, reason: "unsafe" })
      await expect(review()).rejects.toThrow("Security review blocked")
      expect(state.removeProject).toHaveBeenCalledWith("review-project")
      expect(state.cleanup).toHaveBeenCalledOnce()
    })

    it("removes the review project when the review fails", async () => {
      setup(new Error("agent failed"))
      await expect(review()).rejects.toThrow("agent failed")
      expect(state.removeProject).toHaveBeenCalledWith("review-project")
      expect(state.cleanup).toHaveBeenCalledOnce()
    })

    it("keeps the verdict when project removal fails", async () => {
      setup({ approved: true, reason: "ok" })
      state.removeProject = vi.fn(async () => {
        throw new Error("daemon refused")
      })
      await expect(review()).resolves.toBeUndefined()
      expect(state.cleanup).toHaveBeenCalledOnce()
    })
  }
)
