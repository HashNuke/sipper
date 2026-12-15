defmodule Sipper.Protocol.ManagedTypesTest do
  use ExUnit.Case, async: true

  test "managed operation options and owner messages have public names" do
    for {module, names} <- [
          {Sipper,
           ~w(account_option start_option call_option listen_option probe_option register_option update_option)a},
          {Sipper.Call, ~w(message event cause cleanup fallback_event)a},
          {Sipper.CallOwner, [:event, :message]},
          {Sipper.Binding, [:event]},
          {Sipper.Exchange, [:body, :description, :answer]}
        ] do
      {:ok, types} = Code.Typespec.fetch_types(module)

      for name <- names do
        assert Enum.any?(types, &match?({:type, {^name, _, []}}, &1)),
               "missing #{inspect(module)}.#{name}()"
      end
    end
  end
end
