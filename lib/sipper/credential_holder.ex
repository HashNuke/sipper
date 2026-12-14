defmodule Sipper.CredentialHolder do
  @moduledoc false
  use GenServer
  @before_compile Sipper.Status

  alias Sipper.{Account, Auth, Credential, Message}

  @type t :: pid()
  @type edges :: %{optional({pid(), pos_integer()}) => Credential.service_key()}

  @spec start_link([Credential.t()]) :: GenServer.on_start()
  def start_link(credentials),
    do: GenServer.start_link(__MODULE__, {self(), credentials, [], nil, %{}})

  @spec start([Credential.t()]) :: GenServer.on_start()
  def start(credentials), do: start(credentials, [], nil)

  @spec start([Credential.t()], [pid()], Credential.service_key() | nil) :: GenServer.on_start()
  def start(credentials, endpoints, proxy), do: start(credentials, endpoints, proxy, %{})

  @spec start([Credential.t()], [pid()], Credential.service_key() | nil, edges()) ::
          GenServer.on_start()
  def start(credentials, endpoints, proxy, edges) do
    GenServer.start(__MODULE__, {self(), credentials, endpoints, proxy, edges})
  end

  @type key :: {Credential.service_key(), Auth.scope(), binary(), binary()}

  @doc false
  @spec nonce_key(Credential.service_key(), {Auth.scope(), binary(), binary()}) :: key()
  def nonce_key(service, {scope, realm, nonce}), do: {service, scope, realm, nonce}

  @spec sign_request(pid(), Message.t(), Message.t(), map(), binary(), integer() | nil) ::
          Auth.retry_result()
  def sign_request(holder, request, response, progress, branch, deadline) do
    now = System.monotonic_time(:millisecond)
    timeout = if deadline, do: min(1_000, deadline - now), else: 1_000

    if timeout > 0 do
      job = {:sign, request, response, progress, branch, now + timeout}
      GenServer.call(holder, job, timeout)
    else
      {:error, :auth_unavailable}
    end
  catch
    :exit, _ -> {:error, :auth_unavailable}
  end

  @spec credentials(t()) :: {:ok, [map()]} | {:error, :auth_unavailable}
  def credentials(holder) when is_pid(holder) do
    GenServer.call(holder, :credentials, 1_000)
  catch
    :exit, _reason -> {:error, :auth_unavailable}
  end

  @impl true
  @spec init({pid(), [Credential.t()], [pid()], Credential.service_key() | nil, edges()}) ::
          {:ok, map()}
  def init({owner, credentials, endpoints, proxy, edges}) do
    {:ok,
     %{
       owner: owner,
       monitor: Process.monitor(owner),
       endpoints: endpoints,
       proxy: proxy,
       edges: edges,
       credentials: credentials,
       counts: %{}
     }}
  end

  @impl true
  @spec handle_info(term(), map()) :: {:stop, :normal, map()} | {:noreply, map()}
  def handle_info({:DOWN, ref, :process, _, _}, %{monitor: ref} = state),
    do: {:stop, :normal, state}

  def handle_info(_event, state), do: {:noreply, state}

  @impl true
  @spec handle_call(term(), GenServer.from(), map()) :: {:reply, term(), map()}
  def handle_call(
        {:sign, %Message{method: method} = request, response, progress, branch, deadline},
        {pid, _},
        state
      ) do
    if pid in state.endpoints and signing_open?(method, progress) and
         Process.alive?(state.owner) and
         Sipper.Endpoint.write_open?(System.monotonic_time(:millisecond), deadline) do
      id = progress[:registration_edge]

      proxy =
        proxy_service(method == "REGISTER" and id != nil, state.edges[{pid, id}], state.proxy)

      sign(request, response, progress, branch, state, proxy)
    else
      {:reply, {:error, :auth_unavailable}, state}
    end
  end

  def handle_call(_request, _from, state), do: {:reply, {:error, :auth_unavailable}, state}

  @spec signing_open?(binary(), map()) :: boolean()
  defp signing_open?("REGISTER", %{registration_guard: guard, removal: removal})
       when is_reference(guard) do
    live =
      Sipper.RegistrationPolicy.live?(System.monotonic_time(:millisecond), :atomics.get(guard, 2))

    Sipper.RegistrationPolicy.sign?(:atomics.get(guard, 1) == 1, removal, live)
  end

  defp signing_open?("UPDATE", progress),
    do: update_allowed?(progress[:dialog] == true, progress[:live] == true)

  defp signing_open?(method, _), do: method in ["OPTIONS", "INVITE", "BYE"]

  @doc false
  @spec update_allowed?(boolean(), boolean()) :: boolean()
  def update_allowed?(false, _), do: false
  def update_allowed?(true, live), do: live

  @doc false
  @spec eligible?(boolean(), Credential.service_key(), Credential.service_key() | nil) ::
          boolean()
  def eligible?(false, _, _), do: false
  def eligible?(true, authorized, current), do: authorized === current

  @doc false
  @spec required?(Auth.scope(), binary(), Auth.scope(), binary()) :: boolean()
  def required?(role, realm, role, offered), do: realm === offered
  def required?(_, _, _, _), do: false

  @spec needed([Credential.t()], Auth.scope(), Sipper.Digest.t(), map()) :: [Credential.t()]
  defp needed(eligible, scope, challenge, prior) do
    active = Map.put(prior, scope, challenge)

    Enum.filter(eligible, fn credential ->
      Enum.any?(active, fn {role, current} ->
        required?(credential.scope, credential.realm, role, current.realm)
      end)
    end)
  end

  @doc false
  @spec proxy_service(boolean(), Credential.service_key() | nil, Credential.service_key() | nil) ::
          Credential.service_key() | nil
  def proxy_service(true, edge, _), do: edge
  def proxy_service(false, _, default), do: default

  # The entire read, signed increment and publication is one GenServer call.
  # Select by the logical service, never a resolved endpoint or SRV port.
  @spec sign(Message.t(), Message.t(), map(), binary(), map(), Credential.service_key() | nil) ::
          {:reply, Auth.retry_result(), map()}
  defp sign(request, response, progress, branch, state, proxy) do
    services = %{origin: Account.service_key(request.request_uri), proxy: proxy}

    eligible =
      Enum.filter(state.credentials, fn credential ->
        eligible?(
          credential in progress.credentials,
          Account.service_key(credential.service),
          services[credential.scope]
        )
      end)

    counts = scoped_counts(state.counts, services, progress, response)

    scope = Auth.scope(response.status)
    realms = for credential <- eligible, credential.scope == scope, do: credential.realm

    with {:ok, selected} <-
           Auth.preferred(Auth.permitted(response, scope, progress.profile), realms),
         {:ok, credentials} <- resolve(needed(eligible, scope, selected, progress.signed)),
         {:ok, signed, updated, challenge} <-
           Auth.checked_retry(request, response, credentials, progress, counts, branch) do
      active = Map.put(progress.signed, Auth.scope(response.status), challenge)
      keys = Enum.map(active, fn {role, current} -> {role, current.realm, current.nonce} end)
      used = Map.take(updated, keys)

      committed =
        Enum.reduce(used, state.counts, fn {{role, _, _} = key, count}, acc ->
          Map.put(acc, nonce_key(services[role], key), count)
        end)

      {:reply, {:ok, signed, used, challenge}, %{state | counts: committed}}
    else
      {:error, _} = failure -> {:reply, failure, state}
    end
  end

  # Look up only the presented challenges and the prior signatures that
  # must be renewed. Work per retry is independent of historical nonces.
  @spec scoped_counts(%{optional(key()) => pos_integer()}, map(), map(), Message.t()) ::
          Auth.counts()
  defp scoped_counts(counts, services, progress, response) do
    scope = Auth.scope(response.status)
    offered = Enum.map(Auth.challenges(response, scope), &{scope, &1})

    Enum.reduce(offered ++ Map.to_list(progress.signed), progress.counts, fn {role, challenge},
                                                                             acc ->
      key = {role, challenge.realm, challenge.nonce}

      case Map.fetch(counts, nonce_key(services[role], key)) do
        {:ok, count} -> Map.update(acc, key, count, &max(&1, count))
        :error -> acc
      end
    end)
  end

  @impl true
  @spec format_status(map()) :: map()
  def format_status(status), do: Sipper.Status.redact(status)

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

  @impl true
  @spec handle_cast(term(), map()) :: {:stop, :unexpected_cast, map()}
  def handle_cast(_, state), do: {:stop, :unexpected_cast, state}
end
