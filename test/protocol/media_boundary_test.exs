defmodule Sipper.MediaBoundaryTest do
  use ExUnit.Case, async: true

  test "the root dependency graph contains only signaling and development tools" do
    assert Enum.sort(Enum.map(Mix.Dep.cached(), & &1.app)) ==
             [:bunt, :credo, :file_system, :jason, :lynx]
  end

  test "signaling modules, imports and published types stay independent of media libraries" do
    {:ok, modules} = :application.get_key(:sipper, :modules)
    assert Sipper.CallFlow in modules

    for module <- modules do
      {:ok, {^module, [imports: imports]}} = :beam_lib.chunks(:code.which(module), [:imports])
      {:ok, types} = Code.Typespec.fetch_types(module)
      {:ok, specs} = Code.Typespec.fetch_specs(module)
      symbols = :erlang.term_to_binary({module, imports, types, specs})

      refute Regex.match?(~r/Elixir\.(Membrane|ExSDP|ExRTP|ExOpus|Opus|G711|Codec)/, symbols),
             "media dependency in #{inspect(module)}"
    end
  end
end
