defmodule Sipper.CredentialResolver do
  @moduledoc """
  Retrieves a password for an application-owned, non-secret record ID.

  Use `source: {:resolver, MyResolver, id}` in a managed credential. Sipper
  invokes the callback in a short-lived process after matching the service,
  role and realm. Return `:error` for missing, expired or revoked records.
  The callback must finish within the remaining signing budget (at most
  one second). Password lookups serialize signing on the account. The process
  is killed at the deadline without cleanup. Set shorter timeouts for pooled
  resources. Do not log passwords or rely on process-local state.
  """

  @callback fetch_password(id :: binary()) :: {:ok, binary()} | :error

  @doc false
  @spec fetch(Sipper.Credential.source(), integer()) :: {:ok, binary()} | :error
  def fetch({:env, name}, _deadline) do
    System.fetch_env(name)
  rescue
    ArgumentError -> :error
  end

  def fetch({:resolver, module, id}, deadline) do
    timeout = deadline - System.monotonic_time(:millisecond)
    if timeout > 0, do: await(module, id, timeout), else: :error
  end

  @spec await(module(), binary(), pos_integer()) :: {:ok, binary()} | :error
  defp await(module, id, timeout) do
    dest = :erlang.alias()

    {pid, ref} =
      spawn_monitor(fn ->
        Process.flag(:sensitive, true)
        {:ok, timer} = :timer.kill_after(timeout)
        send(dest, {dest, lookup(module, id)})
        :timer.cancel(timer)
      end)

    result =
      receive do
        {^dest, password} -> password
        {:DOWN, ^ref, :process, ^pid, _} -> :error
      after
        timeout ->
          Process.exit(pid, :kill)
          :error
      end

    :erlang.unalias(dest)
    Process.demonitor(ref, [:flush])

    receive do
      {^dest, _} -> :error
    after
      0 -> result
    end
  end

  @spec lookup(module(), binary()) :: {:ok, binary()} | :error
  defp lookup(module, id) do
    case module.fetch_password(id) do
      {:ok, value} when is_binary(value) -> {:ok, value}
      _ -> :error
    end
  catch
    _, _ -> :error
  end
end
