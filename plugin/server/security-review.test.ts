import { mkdtemp, mkdir, rm, symlink } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { PluginHandlerContext } from "@getpaseo/plugin/server"
import { describe, expect, it, vi } from "vitest"
import { removeReviewProjects, reviewPluginCandidate } from "./security-review"

const candidate = {
  provider: "codex/test-model",
  repositoryPath: "/tmp/plugin-candidate",
  refName: "candidate",
}

function reviewer(
  lastMessage: string | null,
  archiveError: string | null = null,
  settled: { status: string; lastMessage: string | null; error?: string } = {
    status: "idle",
    lastMessage: null,
  }
) {
  const archive = vi.fn(async () => ({
    archivedAt: archiveError ? null : "2026-11-18T00:00:00.000Z",
    error: archiveError,
  }))
  const refetch = vi.fn(async () => ({ entries: [] }))
  const waitForFinish = vi.fn()
    .mockResolvedValueOnce({ status: "idle", lastMessage })
    .mockResolvedValue(settled)
  const createAgent = vi.fn(async (_request: unknown) => ({ waitForFinish, timeline: { refetch } }))
  const paseo = {
    workspaces: {
      create: async () => ({
        archive,
        agents: {
          create: createAgent,
        },
      }),
    },
  } as unknown as PluginHandlerContext["paseo"]
  return { archive, createAgent, paseo, refetch, waitForFinish }
}

describe("plugin security review", () => {
  it("returns explicit approval after archiving the review workspace", async () => {
    const { archive, createAgent, paseo } = reviewer(
      null,
      null,
      { status: "idle", lastMessage: '{"approved":true,"reason":"No unsafe behavior found."}' }
    )
    await expect(reviewPluginCandidate(paseo, candidate)).resolves.toEqual({
      approved: true,
      reason: "No unsafe behavior found.",
    })
    expect(archive).toHaveBeenCalled()
    expect(createAgent.mock.calls[0][0]).toMatchObject({
      config: {
        options: {
          sandbox_mode: "read-only",
          approval_policy: "never",
          web_search: "disabled",
        },
      },
    })
    expect((createAgent.mock.calls[0][0] as { config: object }).config).not.toHaveProperty("modeId")
  })

  it.each([null, "Reviewing the candidate."])(
    "uses the settled daemon verdict after initial message %s",
    async (initial) => {
      const { paseo } = reviewer(initial, null, {
        status: "idle",
        lastMessage: '{"approved":true,"reason":"Reviewed."}',
      })
      await expect(reviewPluginCandidate(paseo, candidate)).resolves.toEqual({
        approved: true,
        reason: "Reviewed.",
      })
    }
  )

  it.each([
    { status: "idle", lastMessage: null },
    { status: "idle", lastMessage: '{"approved":true,"reason":"Reviewed."}', error: "failed" },
    { status: "running", lastMessage: '{"approved":true,"reason":"Reviewed."}' },
  ])("denies an incomplete settled result", async (settled) => {
    const { paseo } = reviewer(null, null, settled)
    await expect(reviewPluginCandidate(paseo, candidate)).resolves.toMatchObject({ approved: false })
  })

  it("does not hydrate when archival fails", async () => {
    const { paseo } = reviewer(null, "Archive failed", {
      status: "idle",
      lastMessage: '{"approved":true,"reason":"Reviewed."}',
    })
    await expect(reviewPluginCandidate(paseo, candidate)).resolves.toMatchObject({ approved: false })
  })

  it("denies an invalid verdict and still archives the workspace", async () => {
    const { archive, paseo } = reviewer(null, null, {
      status: "idle",
      lastMessage: '{"approved":"true","reason":"Looks safe."}',
    })
    await expect(
      reviewPluginCandidate(paseo, candidate)
    ).resolves.toMatchObject({
      approved: false,
    })
    expect(archive).toHaveBeenCalled()
  })

  it("denies an approval when the workspace cannot be archived", async () => {
    const { paseo } = reviewer(
      '{"approved":true,"reason":"No unsafe behavior found."}',
      "Archive failed"
    )
    await expect(
      reviewPluginCandidate(paseo, candidate)
    ).resolves.toMatchObject({
      approved: false,
    })
  })
})

describe("review project removal", () => {
  const listing = (projects: Array<{ projectId: string; projectRootPath: string }>) =>
    ({ projects: { list: vi.fn(async () => ({ projects })) } }) as unknown as PluginHandlerContext["paseo"]

  it("removes only the project rooted at the review repository", async () => {
    const removeProject = vi.fn(async () => ({}))
    const paseo = listing([
      { projectId: "mine", projectRootPath: "/tmp/paseo-plugin-review-a/review" },
      { projectId: "other-root", projectRootPath: "/tmp/paseo-plugin-review-b/review" },
      { projectId: "same-name", projectRootPath: "/home/user/review" },
    ])
    await removeReviewProjects(paseo, { removeProject }, "/tmp/paseo-plugin-review-a/review")
    expect(removeProject).toHaveBeenCalledTimes(1)
    expect(removeProject).toHaveBeenCalledWith("mine")
  })

  it("matches a project registered under the resolved path", async () => {
    const root = await mkdtemp(join(tmpdir(), "paseo-review-links-"))
    try {
      await mkdir(join(root, "real"))
      await symlink(join(root, "real"), join(root, "link"))
      const removeProject = vi.fn(async () => ({}))
      const paseo = listing([{ projectId: "resolved", projectRootPath: join(root, "real") }])
      await removeReviewProjects(paseo, { removeProject }, join(root, "link"))
      expect(removeProject).toHaveBeenCalledWith("resolved")
    } finally {
      await rm(root, { recursive: true, force: true })
    }
  })

  it("swallows list and removal failures", async () => {
    const paseo = listing([{ projectId: "mine", projectRootPath: "/tmp/r/review" }])
    const removeProject = vi.fn(async () => {
      throw new Error("daemon refused")
    })
    await expect(
      removeReviewProjects(paseo, { removeProject }, "/tmp/r/review")
    ).resolves.toBeUndefined()
    const broken = {
      projects: { list: vi.fn(async () => { throw new Error("offline") }) },
    } as unknown as PluginHandlerContext["paseo"]
    await expect(
      removeReviewProjects(broken, { removeProject }, "/tmp/r/review")
    ).resolves.toBeUndefined()
  })
})
