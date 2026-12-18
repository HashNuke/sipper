defmodule Sipper.SetupTestsTest do
  use ExUnit.Case, async: true

  @moduletag :tmp_dir

  setup %{tmp_dir: root} do
    for dir <- ["bin", "scripts", "deps/lynx"], do: File.mkdir_p!(Path.join(root, dir))
    File.cp!("bin/setup-tests", Path.join(root, "bin/setup-tests"))

    for file <- ["lean-toolchain", "deps/lynx/lean-toolchain"] do
      File.write!(Path.join(root, file), "leanprover/lean4:v4.36.0\n")
    end

    for command <- ["bin/elan", "bin/mix", "scripts/asterisk"] do
      path = Path.join(root, command)

      File.write!(path, """
      #!/bin/sh
      echo "${0##*/} $*" >> calls
      if [ "${0##*/}" = elan ] && [ "$1" = which ]; then
        [ "$ELAN_TOOLCHAIN" = "leanprover/lean4:v4.36.0" ] && [ -f cached ] || exit 1
      fi
      """)

      File.chmod!(path, 0o755)
    end

    run = fn args ->
      System.cmd(Path.join(root, "bin/setup-tests"), args,
        cd: Path.join(root, "bin"),
        env: [{"PATH", "#{root}/bin:#{System.fetch_env!("PATH")}"}],
        stderr_to_stdout: true
      )
    end

    %{run: run, calls: fn -> File.read!(Path.join(root, "calls")) end}
  end

  test "prepares pinned test dependencies and starts the peer only on request", ctx do
    assert {_, 0} = ctx.run.([])
    calls = ctx.calls.()

    assert calls == """
           mix local.hex --if-missing --force
           mix setup
           elan which lean
           elan toolchain install leanprover/lean4:v4.36.0
           mix deps.compile
           """

    assert {_, 0} = ctx.run.(["--asterisk"])
    assert ctx.calls.() =~ "asterisk start\nasterisk status"
  end

  test "reuses a cached pinned Lean toolchain in both CI jobs", ctx do
    File.touch!(Path.join(ctx.tmp_dir, "cached"))

    for args <- [[], ["--asterisk"]] do
      assert {_, 0} = ctx.run.(args)
    end

    refute ctx.calls.() =~ "toolchain install"
    assert ctx.calls.() =~ "mix deps.compile"
    assert ctx.calls.() =~ "asterisk status"
  end

  test "rejects toolchain drift before building or starting Docker", ctx do
    File.write!(Path.join(ctx.tmp_dir, "deps/lynx/lean-toolchain"), "other")
    assert {message, 1} = ctx.run.(["--asterisk"])
    assert message =~ "lean-toolchain"
    refute ctx.calls.() =~ "deps.compile"
    refute ctx.calls.() =~ "asterisk"
  end
end
