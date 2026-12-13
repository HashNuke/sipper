defmodule Sipper.TLS.Verify do
  @moduledoc false
  # `:ssl` verify_fun that enforces the SIP service identity on the peer
  # certificate after chain validation. The built-in hostname match is disabled
  # by the caller so RFC 5922 URI identities and the no-wildcard rule apply.

  @behaviour :ssl_tls

  alias Sipper.TLS.Identity

  @impl true
  @spec verify_fun(binary() | :undefined, term(), binary()) ::
          {:valid, binary()} | {:fail, :tls_identity} | {:unknown, binary()}
  def verify_fun(cert, {:bad_cert, reason}, reference), do: {:fail, reason}
  def verify_fun(_cert, {:extension, _extension}, reference), do: {:unknown, reference}
  def verify_fun(_cert, :valid, reference), do: {:valid, reference}

  def verify_fun(cert, :valid_peer, reference) when is_binary(cert) do
    case Identity.authorize(cert, reference) do
      :ok -> {:valid, reference}
      {:error, :tls_identity} -> {:fail, :handshake_failure}
    end
  end

  def verify_fun(_cert, event, reference) do
    {:unknown, reference}
  end

  @impl true
  @spec code_change(term(), binary(), term()) :: {:ok, binary()}
  def code_change(_old_vsn, reference, _extra), do: {:ok, reference}
end
