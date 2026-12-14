defmodule Sipper.ReleaseTest do
  use ExUnit.Case, async: true

  @moduletag :tmp_dir

  test "version bumps reset lower components without modifying other settings", %{tmp_dir: dir} do
    File.mkdir_p!(Path.join(dir, "bin"))
    script = Path.join(dir, "bin/bump-version")
    File.cp!("bin/bump-version", script)

    for {part, version} <- [{"patch", "1.2.4"}, {"minor", "1.3.0"}, {"major", "2.0.0"}] do
      path = Path.join(dir, "mix.exs")
      source = "  @version \"1.2.3\"\n  app: :sipper\n"
      File.write!(path, source)
      assert {_, 0} = System.cmd(script, [part])
      assert File.read!(path) == String.replace(source, "1.2.3", version)
    end
  end

  test "release tags only a clean, matching changelog once", %{tmp_dir: dir} do
    File.mkdir_p!(Path.join(dir, "bin"))
    script = Path.join(dir, "bin/release")
    File.cp!("bin/release", script)

    git = fn args ->
      {result, 0} = System.cmd("git", args, cd: dir, stderr_to_stdout: true)
      String.trim(result)
    end

    run = fn -> System.cmd(script, [], cd: dir, stderr_to_stdout: true) end
    git.(~w(init -q))
    git.(~w(config user.name Tester))
    git.(~w(config user.email tester@example.invalid))
    git.(~w(config commit.gpgsign false))
    git.(~w(config tag.gpgsign false))
    git.(~w(init -q --bare .git/origin.git))
    git.(~w(remote add origin .git/origin.git))
    File.write!(Path.join(dir, "mix.exs"), "  @version \"1.2.3\"\n")
    changelog = Path.join(dir, "CHANGELOG.md")
    File.write!(changelog, "## Unreleased\n")
    git.(~w(add mix.exs CHANGELOG.md bin))
    git.(~w(commit -qm initial))
    assert {_, 1} = run.()
    File.write!(changelog, "## 1.2.2 - 2026-01-01\n")
    git.(~w(commit -qam mismatch))
    assert {_, 1} = run.()
    File.write!(changelog, "## 1.2.3 - 2026-01-01\n")
    assert {_, 1} = run.()
    git.(~w(commit -qam ready))
    assert {_, 0} = run.()
    assert git.(~w(rev-parse v1.2.3)) == git.(~w(rev-parse HEAD))
    assert {_, 1} = run.()
    git.(~w(push origin v1.2.3))
    git.(~w(tag -d v1.2.3))
    assert {_, 1} = run.()
    assert git.(~w(tag)) == ""
  end
end
