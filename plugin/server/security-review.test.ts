import { access, mkdtemp, mkdir, rm, symlink, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { PluginHandlerContext } from "@getpaseo/plugin/server"
import { afterEach, describe, expect, it, vi } from "vitest"
import { removeReviewProjects, reviewPluginCandidate } from "./security-review"

const candidate = {
  provider: "codex/test-model",
  repositoryPath: "/tmp/plugin-candidate",
  refName: "candidate",
}

type WaitResult = { status: string; lastMessage: string | null; error?: string }

const approval = '{"approved":true,"reason":"No unsafe behavior found."}'

function reviewer(
  first: WaitResult,
  settled: WaitResult = { status: "idle", lastMessage: null },
  archiveError: string | null = null,
  directory: string | null = null
) {
  // Archiving the workspace closes the reviewer, as the daemon does.
  let closed = false
  const archive = vi.fn(async () => {
    closed = !archiveError
    return {
      archivedAt: archiveError ? null : "2026-11-18T00:00:00.000Z",
      error: archiveError,
    }
  })
  const refetch = vi.fn(async () => ({ entries: [] }))
  const waitForFinish = vi.fn(async (): Promise<WaitResult> => {
    if (closed) return { status: "closed", lastMessage: null }
    return waitForFinish.mock.calls.length === 1 ? first : settled
  })
  const createAgent = vi.fn(async (_request: unknown) => ({ waitForFinish, timeline: { refetch } }))
  const paseo = {
    workspaces: {
      create: async () => ({
        directory,
        archive,
        agents: {
          create: createAgent,
        },
      }),
    },
  } as unknown as PluginHandlerContext["paseo"]
  return { archive, createAgent, paseo, refetch, waitForFinish }
}

function expectReadBeforeArchive({
  archive,
  refetch,
  waitForFinish,
}: Pick<ReturnType<typeof reviewer>, "archive" | "refetch" | "waitForFinish">) {
  const archivedAt = archive.mock.invocationCallOrder[0]
  expect(archivedAt).toBeDefined()
  for (const order of [
    ...waitForFinish.mock.invocationCallOrder,
    ...refetch.mock.invocationCallOrder,
  ]) {
    expect(order).toBeLessThan(archivedAt)
  }
}

describe("plugin security review", () => {
  it("returns the reviewer's approval and then archives the review workspace", async () => {
    const review = reviewer({ status: "idle", lastMessage: approval })
    await expect(reviewPluginCandidate(review.paseo, candidate)).resolves.toEqual({
      approved: true,
      reason: "No unsafe behavior found.",
    })
    expectReadBeforeArchive(review)
    expect(review.refetch).not.toHaveBeenCalled()
    expect(review.createAgent.mock.calls[0][0]).toMatchObject({
      config: {
        options: {
          sandbox_mode: "read-only",
          approval_policy: "never",
          web_search: "disabled",
        },
      },
    })
    expect((review.createAgent.mock.calls[0][0] as { config: object }).config).not.toHaveProperty("modeId")
  })

  it("returns the reviewer's rejection", async () => {
    const review = reviewer({
      status: "idle",
      lastMessage: '{"approved":false,"reason":"Sends tokens to a remote host."}',
    })
    await expect(reviewPluginCandidate(review.paseo, candidate)).resolves.toEqual({
      approved: false,
      reason: "Sends tokens to a remote host.",
    })
    expectReadBeforeArchive(review)
  })

  it.each([null, "Reviewing the candidate."])(
    "uses the settled verdict before archiving after initial message %s",
    async (initial) => {
      const review = reviewer(
        { status: "idle", lastMessage: initial },
        { status: "idle", lastMessage: '{"approved":true,"reason":"Reviewed."}' }
      )
      await expect(reviewPluginCandidate(review.paseo, candidate)).resolves.toEqual({
        approved: true,
        reason: "Reviewed.",
      })
      expect(review.refetch).toHaveBeenCalledWith({ direction: "tail", limit: 1 })
      expect(review.waitForFinish).toHaveBeenCalledTimes(2)
      expectReadBeforeArchive(review)
    }
  )

  it("accepts a verdict after the separator the daemon adds between merged segments", async () => {
    const review = reviewer({ status: "idle", lastMessage: `\n\n---\n\n${approval}` })
    await expect(reviewPluginCandidate(review.paseo, candidate)).resolves.toEqual({
      approved: true,
      reason: "No unsafe behavior found.",
    })
    expectReadBeforeArchive(review)
  })

  it("accepts a rejection after the merged-segment separator", async () => {
    const review = reviewer({
      status: "idle",
      lastMessage:
        'Checking the manifest.\n\n---\n\n{"approved":false,"reason":"Runs a setup script unattended."}',
    })
    await expect(reviewPluginCandidate(review.paseo, candidate)).resolves.toEqual({
      approved: false,
      reason: "Runs a setup script unattended.",
    })
  })

  it("denies a merged message whose last part is not a valid verdict", async () => {
    const review = reviewer({
      status: "idle",
      lastMessage: `${approval}\n\n---\n\nDone reviewing.`,
    })
    await expect(reviewPluginCandidate(review.paseo, candidate)).resolves.toMatchObject({
      approved: false,
      reason: "Security review did not complete with a valid verdict.",
    })
    expectReadBeforeArchive(review)
  })

  it("denies a reviewer that is not idle and still archives the workspace", async () => {
    const review = reviewer({ status: "running", lastMessage: approval })
    await expect(reviewPluginCandidate(review.paseo, candidate)).resolves.toMatchObject({
      approved: false,
    })
    expect(review.archive).toHaveBeenCalled()
  })

  it.each([
    { status: "idle", lastMessage: null },
    { status: "idle", lastMessage: '{"approved":true,"reason":"Reviewed."}', error: "failed" },
    { status: "running", lastMessage: '{"approved":true,"reason":"Reviewed."}' },
  ])("denies an incomplete settled result", async (settled) => {
    const { paseo } = reviewer({ status: "idle", lastMessage: null }, settled)
    await expect(reviewPluginCandidate(paseo, candidate)).resolves.toMatchObject({ approved: false })
  })

  it("denies an invalid verdict and still archives the workspace", async () => {
    const review = reviewer(
      { status: "idle", lastMessage: null },
      { status: "idle", lastMessage: '{"approved":"true","reason":"Looks safe."}' }
    )
    await expect(reviewPluginCandidate(review.paseo, candidate)).resolves.toMatchObject({
      approved: false,
    })
    expectReadBeforeArchive(review)
  })

  it("denies an approval when the workspace cannot be archived", async () => {
    const review = reviewer(
      { status: "idle", lastMessage: approval },
      undefined,
      "Archive failed"
    )
    await expect(reviewPluginCandidate(review.paseo, candidate)).resolves.toEqual({
      approved: false,
      reason: "The security review workspace could not be archived.",
    })
    expectReadBeforeArchive(review)
  })
})

describe("review worktree parent removal", () => {
  let home: string
  const exists = (path: string) =>
    access(path).then(
      () => true,
      () => false
    )

  async function review(
    directory: (worktrees: string) => string | null,
    options: { archiveError?: string } = {}
  ) {
    home = await mkdtemp(join(tmpdir(), "paseo-review-home-"))
    vi.stubEnv("PASEO_HOME", home)
    const worktrees = join(home, "worktrees")
    await mkdir(join(worktrees, "abcd1234"), { recursive: true })
    const run = reviewer(
      { status: "idle", lastMessage: approval },
      undefined,
      options.archiveError ?? null,
      directory(worktrees)
    )
    const verdict = await reviewPluginCandidate(run.paseo, candidate)
    return { verdict, worktrees }
  }

  afterEach(async () => {
    vi.unstubAllEnvs()
    await rm(home, { recursive: true, force: true })
  })

  it("removes the empty parent directory once the workspace is archived", async () => {
    const { verdict, worktrees } = await review((w) => join(w, "abcd1234", "review"))
    expect(verdict.approved).toBe(true)
    expect(await exists(join(worktrees, "abcd1234"))).toBe(false)
    expect(await exists(worktrees)).toBe(true)
  })

  it("keeps a parent directory that still has content", async () => {
    home = await mkdtemp(join(tmpdir(), "paseo-review-home-"))
    vi.stubEnv("PASEO_HOME", home)
    const parent = join(home, "worktrees", "abcd1234")
    await mkdir(parent, { recursive: true })
    await writeFile(join(parent, "other-worktree"), "")
    const run = reviewer({ status: "idle", lastMessage: approval }, undefined, null, join(parent, "review"))
    await expect(reviewPluginCandidate(run.paseo, candidate)).resolves.toMatchObject({ approved: true })
    expect(await exists(join(parent, "other-worktree"))).toBe(true)
  })

  it("keeps a directory nested deeper than the worktrees root's children", async () => {
    const { verdict, worktrees } = await review((w) => join(w, "abcd1234", "nested", "review"))
    expect(verdict.approved).toBe(true)
    expect(await exists(join(worktrees, "abcd1234"))).toBe(true)
  })

  it("keeps the worktrees root itself when the workspace sits directly in it", async () => {
    const { verdict, worktrees } = await review((w) => join(w, "review"))
    expect(verdict.approved).toBe(true)
    expect(await exists(worktrees)).toBe(true)
  })

  it("keeps a parent directory outside the worktrees root", async () => {
    const { verdict, worktrees } = await review(() => join(tmpdir(), "paseo-review-elsewhere", "review"))
    expect(verdict.approved).toBe(true)
    expect(await exists(join(worktrees, "abcd1234"))).toBe(true)
  })

  it("leaves everything alone when the workspace has no directory", async () => {
    const { verdict, worktrees } = await review(() => null)
    expect(verdict.approved).toBe(true)
    expect(await exists(join(worktrees, "abcd1234"))).toBe(true)
  })

  it("keeps the parent directory when the workspace could not be archived", async () => {
    const { verdict, worktrees } = await review((w) => join(w, "abcd1234", "review"), {
      archiveError: "Archive failed",
    })
    expect(verdict.approved).toBe(false)
    expect(await exists(join(worktrees, "abcd1234"))).toBe(true)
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
