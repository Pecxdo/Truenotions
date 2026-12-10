from django import forms


class TandaForm(forms.Form):
    nombre = forms.CharField(label="Prenda", max_length=120,
                             widget=forms.TextInput(attrs={"placeholder": "Camiseta Ruta Negra"}))
    coleccion = forms.CharField(label="Colección", max_length=120, required=False)
    talla = forms.CharField(max_length=20, required=False)
    color = forms.CharField(max_length=40, required=False)
    descripcion = forms.CharField(label="Descripción", required=False,
                                  widget=forms.Textarea(attrs={"rows": 2}))
    cantidad = forms.IntegerField(label="Cantidad", min_value=1, max_value=500, initial=1,
                                  help_text="Si es más de 1 se numeran como edición limitada (1/N, 2/N…)")
    edicion = forms.CharField(label="Edición (si es 1 sola)", max_length=20, required=False)
