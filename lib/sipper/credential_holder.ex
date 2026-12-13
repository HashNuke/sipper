defmodule Sipper.CredentialHolder do
  @moduledoc false
  use GenServer

  alias Sipper.Credential

  @type t :: pid()

  @spec start_link([Credential.t()]) :: GenServer.on_start()
  def start_link(credentials), do: GenServer.start_link(__MODULE__, credentials)

  @spec start([Credential.t()]) :: GenServer.on_start()
  def start(credentials), do: GenServer.start(__MODULE__, credentials)

  @spec credentials(t()) :: {:ok, [map()]} | {:error, :auth_unavailable}
  def credentials(holder) when is_pid(holder) do
    GenServer.call(holder, :credentials, 1_000)
  catch
    :exit, _reason -> {:error, :auth_unavailable}
  end

  @impl true
  @spec init([Credential.t()]) :: {:ok, map()} | {:stop, :auth_unavailable}
  def init(credentials) do
    {:ok, %{credentials: credentials}}
  end

  @impl true
  @spec handle_call(term(), GenServer.from(), map()) :: {:reply, term(), map()}
  def handle_call(:credentials, _from, state) do
    {:reply, resolve(state.credentials), state}
  end

  @impl true
  @spec format_status(term(), [term()]) :: [term()]
  def format_status(_reason, [_pdict, _state]) do
    [%{state: :redacted}, %{credentials: :redacted}]
  end

  @spec resolve([Credential.t()]) :: {:ok, [map()]} | {:error, :auth_unavailable}
  defp resolve(credentials) do
    Enum.reduce_while(credentials, {:ok, []}, fn credential, {:ok, acc} ->
      case System.fetch_env(variable(credential.source)) do
        {:ok, password} when password != "" ->
          map = %{
            scope: credential.scope,
            realm: credential.realm,
            username: credential.username,
            service: credential.service,
            password: password
          }

          {:cont, {:ok, [map | acc]}}

        _other ->
          {:halt, {:error, :auth_unavailable}}
      end
    end)
    |> case do
      {:ok, resolved} -> {:ok, Enum.reverse(resolved)}
      {:error, :auth_unavailable} = error -> error
    end
  end

  @spec variable({:env, binary()}) :: binary()
  defp variable({:env, variable}), do: variable
end
